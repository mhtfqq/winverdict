//! Compact in-memory index of the file and folder names of one drive.

use rayon::prelude::*;
use std::path::PathBuf;
use winverdict_core::space::is_system_folder;

pub const ROOT: u32 = 0;
const NONE: u32 = u32::MAX;
const MAGIC: &[u8; 8] = b"WVINDEX1";
const RECORD_BYTES: usize = 7;

const DIR: u8 = 1;
/// Belongs to Windows or an application.
const SYSTEM: u8 = 2;
const REMOVED: u8 = 4;

/// Entries of one folder form a linked list. A parent is always stored before its children.
#[derive(Clone, Copy)]
struct Entry {
    name_start: u32,
    parent: u32,
    first_child: u32,
    next_sibling: u32,
    name_len: u16,
    flags: u8,
}

pub struct Index {
    names: String,
    entries: Vec<Entry>,
    removed: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Filter {
    pub hide_system: bool,
    pub folders_only: bool,
}

/// Matches in one index: the best ones as `(rank, entry)`, and the number of all.
pub struct Matches {
    pub best: Vec<(u64, u32)>,
    pub total: usize,
}

impl Index {
    pub fn new(root: &str) -> Self {
        let mut index = Self {
            names: String::new(),
            entries: Vec::new(),
            removed: 0,
        };
        index.push(root, ROOT, DIR);
        index
    }

    /// Number of files and folders, without the root.
    pub fn len(&self) -> usize {
        self.entries.len() - self.removed - 1
    }

    fn push(&mut self, name: &str, parent: u32, flags: u8) -> Option<u32> {
        let entry = Entry {
            name_start: u32::try_from(self.names.len()).ok()?,
            parent,
            first_child: NONE,
            next_sibling: NONE,
            name_len: u16::try_from(name.len()).ok()?,
            flags,
        };
        let id = u32::try_from(self.entries.len()).ok()?;
        self.names.push_str(name);
        self.entries.push(entry);
        if id != ROOT {
            let parent = &mut self.entries[parent as usize];
            let next = std::mem::replace(&mut parent.first_child, id);
            self.entries[id as usize].next_sibling = next;
        }
        Some(id)
    }

    /// Adds an entry without checking whether it exists.
    pub fn add(&mut self, parent: u32, name: &str, is_dir: bool) -> Option<u32> {
        let above = self.entries[parent as usize].flags;
        let mut flags = above & SYSTEM;
        if is_dir {
            flags |= DIR;
        }
        if is_system_folder(name, parent == ROOT) {
            flags |= SYSTEM;
        }
        self.push(name, parent, flags)
    }

    pub fn name(&self, id: u32) -> &str {
        self.entry_name(&self.entries[id as usize])
    }

    fn entry_name(&self, entry: &Entry) -> &str {
        let start = entry.name_start as usize;
        &self.names[start..start + entry.name_len as usize]
    }

    pub fn is_dir(&self, id: u32) -> bool {
        self.entries[id as usize].flags & DIR != 0
    }

    pub fn path(&self, id: u32) -> PathBuf {
        let mut names = Vec::new();
        let mut current = id;
        while current != ROOT {
            names.push(self.name(current));
            current = self.entries[current as usize].parent;
        }
        let mut path = PathBuf::from(self.name(ROOT));
        path.extend(names.iter().rev());
        path
    }

    fn children(&self, parent: u32) -> impl Iterator<Item = u32> + '_ {
        let present = |id: u32| (id != NONE).then_some(id);
        let first = present(self.entries[parent as usize].first_child);
        std::iter::successors(first, move |id| {
            present(self.entries[*id as usize].next_sibling)
        })
    }

    pub fn child(&self, parent: u32, name: &str) -> Option<u32> {
        self.children(parent)
            .find(|id| same_name(self.name(*id), name))
    }

    /// Finds an entry by its path below the root.
    pub fn find(&self, relative: &str) -> Option<u32> {
        relative
            .split('\\')
            .filter(|name| !name.is_empty())
            .try_fold(ROOT, |id, name| self.child(id, name))
    }

    pub fn rename(&mut self, id: u32, name: &str) {
        let (Ok(start), Ok(len)) = (u32::try_from(self.names.len()), u16::try_from(name.len()))
        else {
            return;
        };
        self.names.push_str(name);
        let entry = &mut self.entries[id as usize];
        entry.name_start = start;
        entry.name_len = len;
    }

    /// Removes an entry and everything below it.
    pub fn remove(&mut self, id: u32) {
        if id == ROOT {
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
    }

    pub fn needs_compaction(&self) -> bool {
        self.removed > 100_000 && self.removed > self.entries.len() / 4
    }

    /// Copy without the remains of removed entries.
    pub fn compacted(&self) -> Self {
        let mut new = Self {
            names: String::with_capacity(self.names.len()),
            entries: Vec::with_capacity(self.entries.len() - self.removed),
            removed: 0,
        };
        let mut new_ids = vec![NONE; self.entries.len()];
        for (id, entry) in self.entries.iter().enumerate() {
            if entry.flags & REMOVED == 0 {
                let parent = if id == 0 {
                    ROOT
                } else {
                    new_ids[entry.parent as usize]
                };
                if let Some(new_id) = new.push(self.entry_name(entry), parent, entry.flags) {
                    new_ids[id] = new_id;
                }
            }
        }
        new
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let compact = self.compacted();
        let records = compact.entries.len() * RECORD_BYTES;
        let mut out = Vec::with_capacity(16 + records + compact.names.len());
        out.extend(MAGIC);
        out.extend((compact.entries.len() as u32).to_le_bytes());
        for entry in &compact.entries {
            out.extend(entry.parent.to_le_bytes());
            out.extend(entry.name_len.to_le_bytes());
            out.push(entry.flags);
        }
        out.extend(compact.names.as_bytes());
        out
    }

    /// Reads a stored index. The file is untrusted, so every reference in it is checked.
    pub fn from_bytes(bytes: &[u8], root: &str) -> Option<Self> {
        let rest = bytes.strip_prefix(MAGIC)?;
        let (count, rest) = rest.split_first_chunk::<4>()?;
        let count = u32::from_le_bytes(*count) as usize;
        let (records, names) = rest.split_at_checked(count.checked_mul(RECORD_BYTES)?)?;
        let mut names = std::str::from_utf8(names).ok()?;
        let mut index = Self {
            names: String::with_capacity(names.len()),
            entries: Vec::with_capacity(count),
            removed: 0,
        };
        for (id, record) in records.as_chunks::<RECORD_BYTES>().0.iter().enumerate() {
            let parent = u32::from_le_bytes(record[..4].try_into().ok()?);
            let len = u16::from_le_bytes(record[4..6].try_into().ok()?);
            let flags = record[6];
            let (name, remaining) = names.split_at_checked(len.into())?;
            names = remaining;
            let valid = if id == 0 {
                parent == ROOT && name == root && flags == DIR
            } else {
                let above = index.entries.get(parent as usize)?;
                above.flags & DIR != 0
                    && flags & REMOVED == 0
                    && !name.is_empty()
                    && !name.contains(['\\', '/'])
                    && name != ".."
            };
            if !valid {
                return None;
            }
            index.push(name, parent, flags)?;
        }
        (count > 0).then_some(index)
    }

    /// Finds the `limit` best names that contain every word of the query.
    pub fn search(&self, query: &Query, filter: Filter, limit: usize) -> Matches {
        const CHUNK: usize = 32 * 1024;
        let mut hits: Vec<(u64, u32)> = self
            .entries
            .par_chunks(CHUNK)
            .enumerate()
            .flat_map_iter(|(chunk, entries)| {
                let first = chunk * CHUNK;
                entries.iter().enumerate().filter_map(move |(i, entry)| {
                    let system = entry.flags & SYSTEM != 0;
                    let id = first + i;
                    if id == 0
                        || entry.flags & REMOVED != 0
                        || filter.hide_system && system
                        || filter.folders_only && entry.flags & DIR == 0
                    {
                        return None;
                    }
                    let quality = query.quality(self.entry_name(entry))?;
                    // An exact name of a system file still beats a vague match elsewhere.
                    let rank = quality + if system { 2 } else { 0 };
                    Some((rank << 32 | u64::from(entry.name_len), id as u32))
                })
            })
            .collect();
        let total = hits.len();
        if total > limit {
            hits.select_nth_unstable(limit);
            hits.truncate(limit);
        }
        hits.sort_unstable();
        Matches { best: hits, total }
    }
}

fn same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
        || !a.is_ascii() && !b.is_ascii() && a.to_lowercase() == b.to_lowercase()
}

enum Term {
    /// Lowercase text without wildcards.
    Text(String),
    /// Lowercase pattern with `*` and `?` for the whole name.
    Pattern(String),
}

/// Words that all have to occur in a name, in any order.
pub struct Query {
    terms: Vec<Term>,
}

impl Query {
    /// `None` if the text contains nothing to search for.
    pub fn parse(text: &str) -> Option<Self> {
        let terms: Vec<Term> = text
            .to_lowercase()
            .split_whitespace()
            .map(|word| {
                if word.contains(['*', '?']) {
                    Term::Pattern(word.to_string())
                } else {
                    Term::Text(word.to_string())
                }
            })
            .collect();
        (!terms.is_empty()).then_some(Self { terms })
    }

    /// 0 for the best kind of match, `None` for no match. The first word decides.
    fn quality(&self, name: &str) -> Option<u64> {
        let mut quality = None;
        for term in &self.terms {
            let this = match term {
                Term::Pattern(pattern) if name.is_ascii() => {
                    let same = |a: u8, b: u8| a.eq_ignore_ascii_case(&b);
                    matches_pattern(name.as_bytes(), pattern.as_bytes(), same).then_some(1)?
                }
                Term::Pattern(pattern) => {
                    let name: Vec<char> = name.to_lowercase().chars().collect();
                    let pattern: Vec<char> = pattern.chars().collect();
                    matches_pattern(&name, &pattern, |a, b| a == b).then_some(1)?
                }
                Term::Text(text) if name.is_ascii() => text_quality(name, text)?,
                Term::Text(text) => text_quality(&name.to_lowercase(), text)?,
            };
            quality.get_or_insert(this);
        }
        quality
    }
}

fn text_quality(name: &str, text: &str) -> Option<u64> {
    let (name, text) = (name.as_bytes(), text.as_bytes());
    let at = find_ignore_case(name, text)?;
    Some(if at == 0 {
        match name.get(text.len()) {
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

/// `text` must be lowercase and not empty.
fn find_ignore_case(name: &[u8], text: &[u8]) -> Option<usize> {
    let last = name.len().checked_sub(text.len())?;
    let first = text[0];
    (0..=last).find(|&i| {
        name[i].to_ascii_lowercase() == first
            && name[i + 1..i + text.len()].eq_ignore_ascii_case(&text[1..])
    })
}

fn matches_pattern<T: Copy + PartialEq + From<u8>>(
    name: &[T],
    pattern: &[T],
    same: impl Fn(T, T) -> bool,
) -> bool {
    let (any_text, any_one) = (T::from(b'*'), T::from(b'?'));
    let (mut n, mut p) = (0, 0);
    // Position after the last `*`, and where its match ends so far.
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() && pattern[p] == any_text {
            p += 1;
            star = Some((p, n));
        } else if p < pattern.len() && (pattern[p] == any_one || same(pattern[p], name[n])) {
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
        let mut index = Index::new(r"C:\");
        let users = index.add(ROOT, "Users", true).unwrap();
        let windows = index.add(ROOT, "Windows", true).unwrap();
        for name in [
            "my-layout.docx",
            "Layout.docx",
            "relayouted.txt",
            "LAYOUT",
            "ÉTÉ Foto.jpg",
        ] {
            index.add(users, name, false);
        }
        index.add(windows, "layout.docx", false);
        index
    }

    fn search(index: &Index, text: &str, filter: Filter) -> Vec<String> {
        let matches = index.search(&Query::parse(text).unwrap(), filter, 100);
        assert_eq!(matches.total, matches.best.len());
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
        let matches = index().search(&Query::parse("layout").unwrap(), Filter::default(), 1);
        assert_eq!((matches.best.len(), matches.total), (1, 5));
        assert_eq!(index().name(matches.best[0].1), "LAYOUT");
    }

    #[test]
    fn wildcards_cover_the_whole_name() {
        let check = |name: &str, pattern: &str| {
            let as_ascii = Query::parse(pattern).unwrap().quality(name).is_some();
            let as_unicode = Query::parse(&format!("{pattern}é")).unwrap();
            let as_unicode = as_unicode.quality(&format!("{name}É")).is_some();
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
        index.rename(id, "plan.txt");
        index.remove(index.find("Windows").unwrap());
        assert!(index.find(r"Windows\layout.docx").is_none());
        assert_eq!(index.len(), 6);

        let bytes = index.to_bytes();
        let stored = Index::from_bytes(&bytes, r"C:\").unwrap();
        assert_eq!(stored.len(), 6);
        assert!(stored.find(r"Users\plan.txt").is_some());
        assert_eq!(search(&stored, "layout", Filter::default()).len(), 3);

        assert!(Index::from_bytes(&bytes, r"D:\").is_none());
        for end in 0..bytes.len() {
            let _ = Index::from_bytes(&bytes[..end], r"C:\");
        }
        for position in 0..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[position] ^= 0xff;
            if let Some(index) = Index::from_bytes(&damaged, r"C:\") {
                search(&index, "a", Filter::default());
            }
        }
    }
}
