//! Compact in-memory index of the file and folder names of one drive.
//!
//! All names are stored in one lower-case text, so a search is a single pass of a vectorized
//! substring search over it instead of a comparison per file. A bitmap remembers which letters
//! were upper case.

use memchr::memmem::Finder;
use rayon::prelude::*;
use std::collections::HashMap;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use winverdict_core::space::is_system_folder;

pub const ROOT: u32 = 0;
const NONE: u32 = u32::MAX;
const MAGIC: &[u8; 8] = b"WVINDEX2";
/// Stored per entry: parent, name length and flags.
const RECORD_BYTES: usize = 7;
/// Before and after every name. File names cannot contain it.
const SEPARATOR: char = '\0';

const DIR: u8 = 1;
/// Belongs to Windows or an application.
const SYSTEM: u8 = 2;
const REMOVED: u8 = 4;

#[derive(Clone, Copy)]
struct Entry {
    /// Increases from entry to entry.
    name_start: u32,
    parent: u32,
    first_child: u32,
    next_sibling: u32,
    name_len: u16,
    flags: u8,
}

/// A place in the change journal of a drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub journal: u64,
    pub usn: i64,
}

pub struct Index {
    /// A separator, then every name followed by a separator.
    text: String,
    /// One bit per byte of `text`, set on the first byte of an upper-case letter.
    upper: Vec<u64>,
    /// The first entry is the root folder.
    entries: Vec<Entry>,
    /// Entry and file ID of every folder, in the order of the entries. The ID is 0 if unknown.
    folders: Vec<(u32, u64)>,
    removed: usize,
    stamp: u64,
}

/// What to leave out of the results.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Filter {
    pub hide_system: bool,
    pub folders_only: bool,
}

#[derive(Default)]
pub struct Matches {
    /// Rank and entry, best first.
    pub best: Vec<(u64, u32)>,
    /// All entries found.
    pub all: Vec<u32>,
}

impl Matches {
    fn keep_best(&mut self, limit: usize) {
        if self.best.len() > limit {
            self.best.select_nth_unstable(limit);
            self.best.truncate(limit);
        }
    }
}

impl Index {
    pub fn new(root: &str, file_id: u64) -> Self {
        let mut index = Self::empty();
        index.push(root, ROOT, DIR, file_id);
        index
    }

    fn empty() -> Self {
        Self {
            text: SEPARATOR.to_string(),
            upper: Vec::new(),
            entries: Vec::new(),
            folders: Vec::new(),
            removed: 0,
            stamp: 0,
        }
    }

    /// Number of files and folders without the root.
    pub fn len(&self) -> usize {
        self.entries.len() - self.removed - 1
    }

    /// Different after every change, and between two indexes.
    pub fn stamp(&self) -> u64 {
        self.stamp
    }

    fn touch(&mut self) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        self.stamp = NEXT.fetch_add(1, Relaxed);
    }

    /// Returns `None` if the name is invalid or the index is full.
    fn push(&mut self, name: &str, parent: u32, flags: u8, file_id: u64) -> Option<u32> {
        if name.contains(SEPARATOR) {
            return None;
        }
        let start = self.text.len();
        let id = self.push_entry(name.len(), parent, flags, file_id)?;
        if name.is_ascii() {
            self.text
                .extend(name.chars().map(|c| c.to_ascii_lowercase()));
        } else {
            self.text.extend(name.chars().map(fold_char));
        }
        self.text.push(SEPARATOR);
        self.upper.resize(self.text.len().div_ceil(64), 0);
        for (offset, c) in name.char_indices() {
            if c.is_ascii_uppercase() || !c.is_ascii() && fold_char(c) != c {
                self.set_upper(start + offset);
            }
        }
        Some(id)
    }

    /// Adds the entry for a name that the caller appends to `text`.
    fn push_entry(&mut self, len: usize, parent: u32, flags: u8, file_id: u64) -> Option<u32> {
        // Also leaves room for the end of the name.
        u32::try_from(self.text.len() + len + 1).ok()?;
        let entry = Entry {
            name_start: self.text.len() as u32,
            parent,
            first_child: NONE,
            next_sibling: NONE,
            name_len: u16::try_from(len).ok()?,
            flags,
        };
        let id = u32::try_from(self.entries.len()).ok()?;
        // Growing in small steps instead of doubling saves up to half of the memory.
        let (free, used) = (self.text.capacity() - self.text.len(), self.text.len());
        if free <= len {
            self.text.reserve_exact(len + 1 + used / 8);
        }
        grow(&mut self.entries);
        self.entries.push(entry);
        if flags & DIR != 0 {
            grow(&mut self.folders);
            self.folders.push((id, file_id));
        }
        if id != ROOT {
            self.link(id, parent);
        }
        self.touch();
        Some(id)
    }

    fn link(&mut self, id: u32, parent: u32) {
        let next = std::mem::replace(&mut self.entries[parent as usize].first_child, id);
        self.entries[id as usize].next_sibling = next;
    }

    fn set_upper(&mut self, at: usize) {
        self.upper[at / 64] |= 1 << (at % 64);
    }

    fn is_upper(&self, at: usize) -> bool {
        self.upper[at / 64] >> (at % 64) & 1 != 0
    }

    pub fn add(&mut self, parent: u32, name: &str, is_dir: bool, file_id: u64) -> Option<u32> {
        let mut flags = self.system_flag(parent, name);
        if is_dir {
            flags |= DIR;
        }
        self.push(name, parent, flags, file_id)
    }

    fn system_flag(&self, parent: u32, name: &str) -> u8 {
        if is_system_folder(name, parent == ROOT) {
            SYSTEM
        } else {
            self.entries[parent as usize].flags & SYSTEM
        }
    }

    fn name_range(&self, id: u32) -> Range<usize> {
        let entry = &self.entries[id as usize];
        let start = entry.name_start as usize;
        start..start + entry.name_len as usize
    }

    /// The name in lower case.
    fn folded(&self, id: u32) -> &str {
        &self.text[self.name_range(id)]
    }

    pub fn name(&self, id: u32) -> String {
        let start = self.name_range(id).start;
        self.folded(id)
            .char_indices()
            .map(|(offset, c)| {
                if self.is_upper(start + offset) {
                    c.to_uppercase().next().unwrap_or(c)
                } else {
                    c
                }
            })
            .collect()
    }

    pub fn is_dir(&self, id: u32) -> bool {
        self.entries[id as usize].flags & DIR != 0
    }

    pub fn is_present(&self, id: u32) -> bool {
        self.entries[id as usize].flags & REMOVED == 0
    }

    /// Entries from the parent of `id` up to the root.
    fn ancestors(&self, id: u32) -> impl Iterator<Item = u32> + '_ {
        let above = |id: u32| (id != ROOT).then(|| self.entries[id as usize].parent);
        std::iter::successors(above(id), move |id| above(*id))
    }

    pub fn depth(&self, id: u32) -> usize {
        self.ancestors(id).count()
    }

    pub fn path(&self, id: u32) -> PathBuf {
        let mut path = PathBuf::from(self.name(ROOT));
        let folders: Vec<u32> = self.ancestors(id).filter(|id| *id != ROOT).collect();
        path.extend(folders.into_iter().rev().map(|id| self.name(id)));
        if id != ROOT {
            path.push(self.name(id));
        }
        path
    }

    pub fn children(&self, parent: u32) -> impl Iterator<Item = u32> + '_ {
        let present = |id: u32| (id != NONE).then_some(id);
        let first = present(self.entries[parent as usize].first_child);
        std::iter::successors(first, move |id| {
            present(self.entries[*id as usize].next_sibling)
        })
    }

    /// Finds a file in a folder, ignoring case like Windows.
    pub fn child(&self, parent: u32, name: &str) -> Option<u32> {
        let name = fold(name);
        self.children(parent).find(|id| self.folded(*id) == name)
    }

    /// Finds an entry by its path below the root.
    pub fn find(&self, relative: &str) -> Option<u32> {
        relative
            .split('\\')
            .filter(|name| !name.is_empty())
            .try_fold(ROOT, |id, name| self.child(id, name))
    }

    /// File ID and entry of every folder.
    pub fn folders_by_id(&self) -> HashMap<u64, u32> {
        self.folders
            .iter()
            .filter(|(id, file_id)| *file_id != 0 && self.is_present(*id))
            .map(|(id, file_id)| (*file_id, *id))
            .collect()
    }

    /// 0 for files, and for folders whose ID is not known.
    pub fn file_id(&self, id: u32) -> u64 {
        let found = self.folders.binary_search_by_key(&id, |(id, _)| *id);
        found.map_or(0, |at| self.folders[at].1)
    }

    /// Whether changes can be assigned to every folder by its file ID.
    pub fn knows_all_folders(&self) -> bool {
        self.folders
            .iter()
            .all(|(id, file_id)| *file_id != 0 || !self.is_present(*id))
    }

    /// Renames a file or folder, or moves it with its content. Returns the new entry, or `None`
    /// if nothing was changed because the content has to be added again.
    pub fn relocate(&mut self, id: u32, parent: u32, name: &str) -> Option<u32> {
        let flags = self.entries[id as usize].flags;
        let same_owner = self.system_flag(parent, name) == flags & SYSTEM;
        if id == ROOT || id == parent || !same_owner || self.ancestors(parent).any(|a| a == id) {
            return None;
        }
        let new = self.push(name, parent, flags, self.file_id(id))?;
        let first_child = std::mem::replace(&mut self.entries[id as usize].first_child, NONE);
        self.entries[new as usize].first_child = first_child;
        let mut child = first_child;
        while child != NONE {
            let child_entry = &mut self.entries[child as usize];
            child_entry.parent = new;
            child = child_entry.next_sibling;
        }
        self.remove(id);
        Some(new)
    }

    /// Removes an entry and everything below it.
    pub fn remove(&mut self, id: u32) {
        if id == ROOT || !self.is_present(id) {
            return;
        }
        let Entry {
            parent,
            next_sibling,
            ..
        } = self.entries[id as usize];
        let previous = self
            .children(parent)
            .find(|child| self.entries[*child as usize].next_sibling == id);
        match previous {
            Some(previous) => self.entries[previous as usize].next_sibling = next_sibling,
            None => self.entries[parent as usize].first_child = next_sibling,
        }
        let mut pending = vec![id];
        while let Some(id) = pending.pop() {
            pending.extend(self.children(id));
            self.entries[id as usize].flags |= REMOVED;
            self.removed += 1;
        }
        self.touch();
    }

    /// Whether removed entries waste a considerable amount of memory.
    pub fn needs_compaction(&self) -> bool {
        self.removed > 100_000 && self.removed > self.entries.len() / 4
    }

    /// A copy without removed entries, in which every folder precedes its content.
    pub fn compacted(&self) -> Self {
        let mut new = Self {
            text: String::with_capacity(self.text.len()),
            upper: Vec::with_capacity(self.upper.len()),
            entries: Vec::with_capacity(self.entries.len() - self.removed),
            ..Self::empty()
        };
        new.text.push(SEPARATOR);
        new.copy_from(self, ROOT, ROOT);
        let mut pending = vec![(ROOT, ROOT)];
        while let Some((old_folder, new_folder)) = pending.pop() {
            for child in self.children(old_folder) {
                if let Some(id) = new.copy_from(self, child, new_folder)
                    && self.is_dir(child)
                {
                    pending.push((child, id));
                }
            }
        }
        new
    }

    fn copy_from(&mut self, other: &Self, id: u32, parent: u32) -> Option<u32> {
        let (from, to) = (other.name_range(id), self.text.len());
        let flags = other.entries[id as usize].flags;
        let file_id = if flags & DIR != 0 {
            other.file_id(id)
        } else {
            0
        };
        let new = self.push_entry(from.len(), parent, flags, file_id)?;
        self.text.push_str(other.folded(id));
        self.text.push(SEPARATOR);
        self.upper.resize(self.text.len().div_ceil(64), 0);
        for (offset, at) in from.enumerate() {
            if other.is_upper(at) {
                self.set_upper(to + offset);
            }
        }
        Some(new)
    }

    /// `position` is a place in the change journal up to which the index is complete.
    pub fn to_bytes(&self, position: Option<Position>) -> Vec<u8> {
        let compact = self.compacted();
        // Journal 0 does not exist.
        let position = position
            .filter(|_| compact.knows_all_folders())
            .unwrap_or(Position { journal: 0, usn: 0 });
        let size = 64
            + compact.entries.len() * RECORD_BYTES
            + compact.folders.len() * 8
            + compact.upper.len() * 8
            + compact.text.len();
        let mut out = Vec::with_capacity(size);
        out.extend(MAGIC);
        out.extend(position.journal.to_le_bytes());
        out.extend(position.usn.to_le_bytes());
        out.extend((compact.entries.len() as u32).to_le_bytes());
        out.extend((compact.folders.len() as u32).to_le_bytes());
        for entry in &compact.entries {
            out.extend(entry.parent.to_le_bytes());
            out.extend(entry.name_len.to_le_bytes());
            out.push(entry.flags);
        }
        out.extend(compact.folders.iter().flat_map(|(_, id)| id.to_le_bytes()));
        out.extend(compact.upper.iter().flat_map(|word| word.to_le_bytes()));
        out.extend(compact.text.as_bytes());
        out
    }

    /// Reads a stored index of the drive `root`. The file is untrusted: entries must form a tree
    /// and names must not lead out of their folder.
    pub fn from_bytes(bytes: &[u8], root: &str) -> Option<(Self, Option<Position>)> {
        let rest = bytes.strip_prefix(MAGIC)?;
        let (journal, rest) = rest.split_first_chunk()?;
        let (usn, rest) = rest.split_first_chunk()?;
        let (count, rest) = rest.split_first_chunk()?;
        let (folder_count, rest) = rest.split_first_chunk()?;
        let count = u32::from_le_bytes(*count) as usize;
        let folder_count = u32::from_le_bytes(*folder_count) as usize;
        let (records, rest) = rest.split_at_checked(count.checked_mul(RECORD_BYTES)?)?;
        let (folder_ids, rest) = rest.split_at_checked(folder_count.checked_mul(8)?)?;
        let records = records.as_chunks::<RECORD_BYTES>().0;
        let name_len = |record: &[u8; RECORD_BYTES]| u16::from_le_bytes([record[4], record[5]]);

        let text_len = 1 + records
            .iter()
            .map(|r| usize::from(name_len(r)) + 1)
            .sum::<usize>();
        let (upper, text) = rest.split_at_checked(text_len.div_ceil(64) * 8)?;
        let text = std::str::from_utf8(text).ok()?;
        if text.len() != text_len || u32::try_from(text_len).is_err() {
            return None;
        }
        let mut names = text.strip_prefix(SEPARATOR)?;
        let mut folder_ids = folder_ids.as_chunks::<8>().0.iter();
        let mut index = Self::empty();
        index.entries.reserve_exact(count);
        index.folders.reserve_exact(folder_count);
        for (id, record) in records.iter().enumerate() {
            let parent = u32::from_le_bytes([record[0], record[1], record[2], record[3]]);
            let flags = record[6];
            let (name, remaining) = names.split_at_checked(name_len(record).into())?;
            names = remaining.strip_prefix(SEPARATOR)?;
            let valid = if id == 0 {
                parent == ROOT && name == fold(root) && flags == DIR
            } else {
                let above = index.entries.get(parent as usize)?;
                above.flags & DIR != 0
                    && flags & REMOVED == 0
                    && !matches!(name, "" | "." | "..")
                    && !name.contains([SEPARATOR, '\\', '/', ':'])
            };
            if !valid {
                return None;
            }
            let file_id = if flags & DIR != 0 {
                u64::from_le_bytes(*folder_ids.next()?)
            } else {
                0
            };
            let entry = index.push_entry(name.len(), parent, flags, file_id)?;
            // The text is complete already, so only its end moves.
            index.entries[entry as usize].name_start =
                (text_len - names.len() - name.len() - 1) as u32;
        }
        if count == 0 || !names.is_empty() || folder_ids.next().is_some() {
            return None;
        }
        index.text = text.to_string();
        let words = upper.as_chunks::<8>().0.iter();
        index.upper = words.map(|word| u64::from_le_bytes(*word)).collect();
        let position = Position {
            journal: u64::from_le_bytes(*journal),
            usn: i64::from_le_bytes(*usn),
        };
        Some((index, Some(position).filter(|p| p.journal != 0)))
    }

    /// Finds names on all processor cores. `within` limits the search to these entries.
    pub fn search(
        &self,
        query: &Query,
        filter: Filter,
        limit: usize,
        within: Option<&[u32]>,
    ) -> Matches {
        const CHUNK: usize = 32 * 1024;
        let check = |found: &mut Matches, id: u32| {
            let entry = &self.entries[id as usize];
            let system = entry.flags & SYSTEM != 0;
            if id == ROOT
                || entry.flags & REMOVED != 0
                || filter.hide_system && system
                || filter.folders_only && entry.flags & DIR == 0
            {
                return;
            }
            if let Some(quality) = query.quality(self.folded(id)) {
                // An exact name of a system file still beats a vague match elsewhere.
                let rank = quality + if system { 2 } else { 0 };
                found.all.push(id);
                found
                    .best
                    .push((rank << 32 | u64::from(entry.name_len), id));
                // Short texts match millions of names, and keeping all of them would be slow.
                if found.best.len() >= 4 * limit.max(256) {
                    found.keep_best(limit);
                }
            }
        };
        let finish = |mut found: Matches| {
            found.keep_best(limit);
            found
        };
        let parts: Vec<Matches> = match within {
            Some(ids) => ids
                .par_chunks(CHUNK / 8)
                .map(|ids| {
                    let mut found = Matches::default();
                    ids.iter().for_each(|id| check(&mut found, *id));
                    finish(found)
                })
                .collect(),
            None => (0..self.entries.len().div_ceil(CHUNK))
                .into_par_iter()
                .map(|chunk| {
                    let start = chunk * CHUNK;
                    let end = (start + CHUNK).min(self.entries.len());
                    let mut found = Matches::default();
                    self.candidates(start..end, query, |id| check(&mut found, id));
                    finish(found)
                })
                .collect(),
        };
        let mut matches = Matches::default();
        for part in parts {
            matches.all.extend(part.all);
            matches.best.extend(part.best);
        }
        matches.keep_best(limit);
        matches.best.sort_unstable();
        matches
    }

    /// Calls `check` for every entry in `range` whose name may match.
    fn candidates(&self, range: Range<usize>, query: &Query, mut check: impl FnMut(u32)) {
        let Some(needle) = &query.needle else {
            return range.for_each(|id| check(id as u32));
        };
        let start_of = |id: usize| self.entries[id].name_start as usize;
        let end = match self.entries.get(range.end) {
            Some(next) => next.name_start as usize,
            None => self.text.len(),
        };
        let text = self.text.as_bytes();
        // The separators around a name are part of it, because a needle may contain them.
        let mut at = start_of(range.start) - 1;
        let mut id = range.start;
        while let Some(found) = needle.finder.find(&text[at..end]) {
            let position = at + found + needle.starts_name as usize;
            // The entry is close to the previous one if there are many matches.
            let mut step = 1;
            while id + step < range.end && start_of(id + step) <= position {
                id += step;
                step *= 2;
            }
            let near = &self.entries[id..(id + step).min(range.end)];
            id += near.partition_point(|e| e.name_start as usize <= position) - 1;
            check(id as u32);
            id += 1;
            if id == range.end {
                return;
            }
            at = start_of(id) - 1;
        }
    }
}

fn grow<T>(list: &mut Vec<T>) {
    if list.len() == list.capacity() {
        list.reserve_exact(1 + list.len() / 8);
    }
}

/// Lower case, but only if that can be undone and does not change the length.
fn fold_char(c: char) -> char {
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(low), None) if low.len_utf8() == c.len_utf8() && low.to_uppercase().eq([c]) => low,
        _ => c,
    }
}

fn fold(text: &str) -> String {
    text.chars().map(fold_char).collect()
}

enum Term {
    Text(Box<Finder<'static>>),
    /// With `*` or `?`, for the whole name.
    Pattern(String),
}

/// Text that every match contains, used to skip all other names quickly.
struct Needle {
    finder: Finder<'static>,
    /// Begins with the separator before the name.
    starts_name: bool,
}

/// Words that all have to occur in a name, in any order.
pub struct Query {
    terms: Vec<Term>,
    needle: Option<Needle>,
}

impl Query {
    pub fn parse(text: &str) -> Option<Self> {
        if text.contains(SEPARATOR) {
            return None;
        }
        let text = fold(text);
        let mut terms = Vec::new();
        let mut longest = String::new();
        for word in text.split_whitespace() {
            let mut offer = |part: &str| {
                if part.len() > longest.len() {
                    longest = part.to_string();
                }
            };
            if word.contains(['*', '?']) {
                // The first and the last part include the edge of the name.
                format!("{SEPARATOR}{word}{SEPARATOR}")
                    .split(['*', '?'])
                    .filter(|part| *part != "\0")
                    .for_each(&mut offer);
                terms.push(Term::Pattern(word.to_string()));
            } else {
                offer(word);
                terms.push(Term::Text(Box::new(Finder::new(word).into_owned())));
            }
        }
        let needle = (!longest.is_empty()).then(|| Needle {
            finder: Finder::new(&longest).into_owned(),
            starts_name: longest.starts_with(SEPARATOR),
        });
        (!terms.is_empty()).then_some(Self { terms, needle })
    }

    /// Whether `other` finds everything that this query finds, as while a word is being typed.
    pub fn narrows(&self, other: &Self) -> bool {
        other.terms.iter().all(|term| {
            match term {
            Term::Text(shorter) => self.terms.iter().any(|term| {
                matches!(term, Term::Text(longer) if shorter.find(longer.needle()).is_some())
            }),
            Term::Pattern(_) => false,
        }
        })
    }

    /// How well a lower-case name matches the first word, 0 is best. `None` if a word is missing.
    fn quality(&self, name: &str) -> Option<u64> {
        let mut quality = None;
        for term in &self.terms {
            let this = match term {
                Term::Pattern(pattern) if name.is_ascii() || !pattern.contains('?') => {
                    matches_pattern(name.as_bytes(), pattern.as_bytes()).then_some(1)?
                }
                Term::Pattern(pattern) => {
                    let name: Vec<char> = name.chars().collect();
                    let pattern: Vec<char> = pattern.chars().collect();
                    matches_pattern(&name, &pattern).then_some(1)?
                }
                Term::Text(text) => text_quality(name.as_bytes(), text)?,
            };
            quality.get_or_insert(this);
        }
        quality
    }
}

fn text_quality(name: &[u8], text: &Finder) -> Option<u64> {
    let at = text.find(name)?;
    Some(if at == 0 {
        match name.get(text.needle().len()) {
            None => 0,
            Some(b'.') => 1,
            Some(_) => 2,
        }
    } else if !name[at - 1].is_ascii_alphanumeric() {
        3
    } else {
        4
    })
}

/// `*` stands for any text and `?` for one element.
fn matches_pattern<T: Copy + PartialEq + From<u8>>(name: &[T], pattern: &[T]) -> bool {
    let (any_text, any_one) = (T::from(b'*'), T::from(b'?'));
    let (mut n, mut p) = (0, 0);
    // Position after the last `*`, and where its match ends so far.
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() && pattern[p] == any_text {
            p += 1;
            star = Some((p, n));
        } else if p < pattern.len() && (pattern[p] == any_one || pattern[p] == name[n]) {
            n += 1;
            p += 1;
        } else if let Some((after, end)) = star {
            star = Some((after, end + 1));
            p = after;
            n = end + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == any_text)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn index() -> Index {
        let mut index = Index::new(r"C:\", 5);
        let users = index.add(ROOT, "Users", true, 6).unwrap();
        let windows = index.add(ROOT, "Windows", true, 7).unwrap();
        for name in [
            "my-layout.docx",
            "Layout.docx",
            "relayouted.txt",
            "LAYOUT",
            "ÉTÉ Foto.jpg",
        ] {
            index.add(users, name, false, 0);
        }
        index.add(windows, "layout.docx", false, 0);
        index
    }

    fn search(index: &Index, text: &str, filter: Filter) -> Vec<String> {
        let query = Query::parse(text).unwrap();
        let matches = index.search(&query, filter, 100, None);
        assert_eq!(matches.all.len(), matches.best.len());
        let everything: Vec<u32> = (0..index.entries.len() as u32).collect();
        let again = index.search(&query, filter, 100, Some(&everything));
        assert_eq!((&again.best, &again.all), (&matches.best, &matches.all));
        let paths = matches.best.iter().map(|(_, id)| index.path(*id));
        paths.map(|p| p.display().to_string()).collect()
    }

    #[test]
    fn best_matches_come_first() {
        let index = index();
        let all = Filter::default();
        assert_eq!(
            search(&index, "layout", all),
            [
                r"C:\Users\LAYOUT",
                r"C:\Users\Layout.docx",
                r"C:\Windows\layout.docx",
                r"C:\Users\my-layout.docx",
                r"C:\Users\relayouted.txt",
            ]
        );
        let mine = Filter {
            hide_system: true,
            folders_only: false,
        };
        assert_eq!(search(&index, "*.docx", mine).len(), 2);
        assert_eq!(search(&index, "docx my", all), [r"C:\Users\my-layout.docx"]);
        assert_eq!(search(&index, "été", all), [r"C:\Users\ÉTÉ Foto.jpg"]);
        let folders = Filter {
            hide_system: false,
            folders_only: true,
        };
        assert_eq!(search(&index, "s", folders).len(), 2);
        assert!(Query::parse("  ").is_none());
    }

    #[test]
    fn limit_keeps_the_best_and_counts_all() {
        let query = Query::parse("layout").unwrap();
        let matches = index().search(&query, Filter::default(), 1, None);
        assert_eq!((matches.best.len(), matches.all.len()), (1, 5));
        assert_eq!(index().name(matches.best[0].1), "LAYOUT");
    }

    #[test]
    fn wildcards_cover_the_whole_name() {
        let check = |name: &str, pattern: &str| {
            let as_ascii = Query::parse(pattern)
                .unwrap()
                .quality(&fold(name))
                .is_some();
            let as_unicode = Query::parse(&format!("{pattern}é")).unwrap();
            let as_unicode = as_unicode.quality(&fold(&format!("{name}É"))).is_some();
            assert_eq!(as_ascii, as_unicode, "{name} {pattern}");
            as_ascii
        };
        assert!(check("report-2024.pdf", "*2024*.pdf"));
        assert!(check("aab", "a*ab") && check("abc", "a?c") && check("", "*"));
        assert!(!check("report.pdf.exe", "*.pdf") && !check("abc", "a?"));
    }

    #[test]
    fn changes_are_applied_and_survive_storing() {
        let mut index = index();
        let id = index.find(r"users\layout").unwrap();
        index.relocate(id, index.find("Users").unwrap(), "Plan É.txt");
        index.remove(index.find("Windows").unwrap());
        assert!(index.find(r"Windows\layout.docx").is_none());
        assert_eq!(index.len(), 6);

        let position = Position { journal: 1, usn: 2 };
        let bytes = index.to_bytes(Some(position));
        let (stored, stored_position) = Index::from_bytes(&bytes, r"C:\").unwrap();
        assert_eq!((stored.len(), stored_position), (6, Some(position)));
        let plan = stored.find(r"Users\PLAN é.txt").unwrap();
        assert_eq!(stored.path(plan).to_str(), Some(r"C:\Users\Plan É.txt"));
        assert_eq!(stored.folders_by_id(), HashMap::from([(5, 0), (6, 1)]));
        assert_eq!(search(&stored, "layout", Filter::default()).len(), 3);

        assert!(Index::from_bytes(&bytes, r"D:\").is_none());
        for end in 0..bytes.len() {
            let _ = Index::from_bytes(&bytes[..end], r"C:\");
        }
        for position in 0..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[position] ^= 0xff;
            if let Some((index, _)) = Index::from_bytes(&damaged, r"C:\") {
                search(&index, "a", Filter::default());
            }
        }
    }

    #[test]
    fn a_search_finds_the_same_as_a_comparison_of_every_name() {
        let mut index = index();
        let folder = index.find("Users").unwrap();
        let parts = ["a", "B", "ab", ".pdf", "É", "ß", "İ", "ก", " ", "x-1", "Ω"];
        for i in 0..3000 {
            let name = [parts[i % 11], parts[i / 11 % 11], parts[i / 121 % 11]].concat();
            let id = index.add(folder, &name, i % 5 == 0, 100 + i as u64);
            assert_eq!(index.name(id.unwrap()), name);
        }
        for text in [
            "a", "ab", "É", "é.pdf", "*.pdf", "ab*", "*ab*", "a?", "?", "*", "ก*", "*é", "b a",
            "a*b x", "İ", "ß", "zzz", "users",
        ] {
            let query = Query::parse(text).unwrap();
            let found = index.search(&query, Filter::default(), 10, None).all;
            let expected: Vec<u32> = (1..index.entries.len() as u32)
                .filter(|id| query.quality(index.folded(*id)).is_some())
                .collect();
            assert_eq!(found, expected, "{text}");
        }
    }

    #[test]
    fn typing_on_narrows_the_search() {
        let narrows = |text: &str, before: &str| {
            Query::parse(text)
                .unwrap()
                .narrows(&Query::parse(before).unwrap())
        };
        assert!(narrows("layout", "lay") && narrows("layout 2024", "layout"));
        assert!(narrows("my LAYOUT", "layo y"));
        assert!(!narrows("lay", "layout") && !narrows("a.pdf", "*.pdf"));
        assert!(!narrows("lay*", "lay") && !narrows("plan", "layout"));
    }

    #[test]
    fn folders_move_with_their_content() {
        let mut index = index();
        let users = index.find("Users").unwrap();
        let deep = index.add(users, "Deep", true, 8).unwrap();
        assert!(index.relocate(users, deep, "Loop").is_none());
        // Content of a Windows folder is marked, so it cannot simply be taken along.
        assert!(
            index
                .relocate(index.find("Windows").unwrap(), users, "Old")
                .is_none()
        );

        let moved = index.relocate(deep, ROOT, "Top").unwrap();
        let moved = (moved, index.relocate(users, moved, "People").unwrap());
        assert!(index.find("Users").is_none());
        assert_eq!(
            index
                .find(r"top\people\layout.docx")
                .map(|id| index.depth(id)),
            Some(3)
        );
        assert_eq!(index.len(), 9);
        let ids = index.folders_by_id();
        assert_eq!((ids[&8], ids[&6]), moved);

        // Parents may come after their content now, but not in a stored index.
        let (stored, _) = Index::from_bytes(&index.to_bytes(None), r"C:\").unwrap();
        assert!(stored.find(r"top\people\layout.docx").is_some());
        assert_eq!((stored.len(), stored.folders_by_id().len()), (9, 4));
    }
}
