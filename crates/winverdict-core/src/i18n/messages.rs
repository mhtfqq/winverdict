use super::Locale;

/// Declares UI and report texts as `Variant: en, id, th;`.
macro_rules! message_catalog {
    ($($variant:ident: $en:literal, $id:literal, $th:literal;)+) => {
        /// Key of a translatable UI or report text.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Msg { $($variant),+ }

        impl Msg {
            pub const ALL: &'static [Msg] = &[$(Msg::$variant),+];

            pub const fn text(self, locale: Locale) -> &'static str {
                match self { $(Msg::$variant => match locale {
                    Locale::En => $en, Locale::Id => $id, Locale::Th => $th,
                }),+ }
            }
        }
    };
}

impl Msg {
    /// Sentences collectors may store as probe notes, in the exact canonical English form.
    pub const PROBE_NOTES: &'static [Msg] = &[
        Msg::NoteBootLogRestricted,
        Msg::NoteProtectedProcesses,
        Msg::NoteDriveIoctlAdmin,
        Msg::NoteWheaUnreadable,
        Msg::NoteTaskSchedulerInit,
        Msg::NoteTaskSchedulerConnect,
        Msg::NoteTaskSchedulerFolder,
        Msg::NoteNoProcesses,
        Msg::NoteCancelled,
        Msg::NoteNotCollected,
    ];

    /// Reclaimable bucket categories, keyed by their English text.
    pub const BUCKETS: &'static [Msg] = &[
        Msg::BucketUserTemp,
        Msg::BucketWindowsTemp,
        Msg::BucketWindowsUpdate,
        Msg::BucketMinidumps,
        Msg::BucketCrashDumps,
        Msg::BucketDxCache,
        Msg::BucketNvidiaCache,
        Msg::BucketAmdCache,
        Msg::BucketNpm,
        Msg::BucketPip,
        Msg::BucketCargo,
        Msg::BucketNuget,
        Msg::BucketRecycleBin,
    ];
}

message_catalog! {
    // --- Probe notes -----------------------------------------------------------------------
    NoteBootLogRestricted: "Could not query Diagnostics-Performance Event Log (run as Administrator if restricted).", "Tidak dapat membaca Event Log Diagnostics-Performance (jalankan sebagai Administrator bila dibatasi).", "อ่าน Event Log ของ Diagnostics-Performance ไม่ได้ (หากถูกจำกัด ให้เรียกใช้ในฐานะผู้ดูแลระบบ)";
    NoteProtectedProcesses: "Paths and GDI/USER object counts of protected system processes require Administrator mode.", "Path dan jumlah objek GDI/USER proses sistem yang dilindungi memerlukan mode Administrator.", "พาธและจำนวนออบเจ็กต์ GDI/USER ของโปรเซสระบบที่ถูกป้องกัน ต้องใช้โหมดผู้ดูแลระบบ";
    NoteDriveIoctlAdmin: "Raw physical drive SMART/temperature IOCTLs require Administrator mode for full hardware depth.", "IOCTL SMART/suhu drive fisik memerlukan mode Administrator untuk data perangkat keras lengkap.", "การอ่าน SMART/อุณหภูมิจากไดรฟ์โดยตรงต้องใช้โหมดผู้ดูแลระบบเพื่อให้ได้ข้อมูลครบ";
    NoteWheaUnreadable: "Could not read System Event Log for WHEA records.", "Tidak dapat membaca catatan WHEA dari System Event Log.", "อ่านบันทึก WHEA จาก System Event Log ไม่ได้";
    NoteTaskSchedulerInit: "Could not initialize Windows Task Scheduler COM service.", "Tidak dapat memulai layanan COM Penjadwal Tugas Windows.", "เริ่มบริการ COM ของ Task Scheduler ไม่ได้";
    NoteTaskSchedulerConnect: "Failed to connect to Windows Task Scheduler.", "Gagal terhubung ke Penjadwal Tugas Windows.", "เชื่อมต่อกับ Task Scheduler ไม่สำเร็จ";
    NoteTaskSchedulerFolder: "Failed to open root Task Scheduler folder.", "Gagal membuka folder utama Penjadwal Tugas.", "เปิดโฟลเดอร์หลักของ Task Scheduler ไม่สำเร็จ";
    NoteNoProcesses: "Could not enumerate running processes.", "Tidak dapat membaca daftar proses yang berjalan.", "อ่านรายการโปรเซสที่ทำงานอยู่ไม่ได้";
    NoteCancelled: "Scan cancelled.", "Pemindaian dibatalkan.", "ยกเลิกการสแกนแล้ว";
    NoteNotCollected: "Not collected in this snapshot version.", "Tidak dikumpulkan pada versi snapshot ini.", "ไม่ได้เก็บข้อมูลส่วนนี้ในสแนปช็อตเวอร์ชันนี้";

    // --- Domains ---------------------------------------------------------------------------
    DomainBoot: "Boot, Startup & Persistence", "Boot, Startup & Persistensi", "การเริ่มระบบและแอปเริ่มต้น";
    DomainCpu: "CPU, Topology & Throttling", "CPU, Topologi & Throttling", "CPU โครงสร้างคอร์ และการลดความเร็ว";
    DomainMemory: "Memory & Leak Forensics", "Forensik Memori & Kebocoran", "หน่วยความจำและการรั่วไหล";
    DomainProcess: "Live Process & I/O Profiler", "Profil Proses & I/O Langsung", "โปรไฟล์โปรเซสและ I/O แบบสด";
    DomainStorage: "Storage Health, Latency & Hygiene", "Kesehatan, Latensi & Kebersihan Penyimpanan", "สุขภาพ ความหน่วง และความสะอาดของที่เก็บข้อมูล";
    DomainKernel: "Kernel, Driver & Timer Latency", "Latensi Kernel, Driver & Timer", "ความหน่วงของเคอร์เนล ไดรเวอร์ และตัวจับเวลา";
    DomainGpu: "GPU, VRAM & Display Pipeline", "GPU, VRAM & Jalur Tampilan", "GPU, VRAM และการแสดงผล";
    DomainPower: "Power, Battery & Modern Standby", "Daya, Baterai & Modern Standby", "พลังงาน แบตเตอรี่ และ Modern Standby";
    DomainNetwork: "Network & OS Reliability", "Keandalan Jaringan & OS", "ความเสถียรของเครือข่ายและระบบ";
    DomainShortBoot: "Boot & Startup", "Boot & Startup", "การเริ่มระบบ";
    DomainShortCpu: "CPU & Topology", "CPU & Topologi", "CPU";
    DomainShortMemory: "Memory & Leaks", "Memori & Kebocoran", "หน่วยความจำ";
    DomainShortProcess: "Live Processes", "Proses Langsung", "โปรเซส";
    DomainShortStorage: "Storage & Disk", "Penyimpanan & Disk", "ที่เก็บข้อมูล";
    DomainShortKernel: "Kernel & Latency", "Kernel & Latensi", "เคอร์เนล";
    DomainShortGpu: "GPU & Display", "GPU & Layar", "GPU และจอภาพ";
    DomainShortPower: "Power & Battery", "Daya & Baterai", "พลังงาน";
    DomainShortNetwork: "Network & OS", "Jaringan & OS", "เครือข่ายและระบบ";

    // --- Severity, verdict bands, status ---------------------------------------------------
    SeverityInfo: "Info", "Info", "ข้อมูล";
    SeverityAdvisory: "Advisory", "Saran", "คำแนะนำ";
    SeverityWarning: "Warning", "Peringatan", "คำเตือน";
    SeverityCritical: "Critical", "Kritis", "วิกฤต";
    BandHealthy: "Healthy", "Sehat", "สุขภาพดี";
    BandMinor: "Minor Bottlenecks", "Hambatan Kecil", "มีคอขวดเล็กน้อย";
    BandDegraded: "Degraded", "Menurun", "ประสิทธิภาพลดลง";
    BandCritical: "Critical Bottlenecks", "Hambatan Kritis", "มีคอขวดวิกฤต";
    StatusOk: "Complete", "Lengkap", "ครบถ้วน";
    StatusPartial: "Partial", "Sebagian", "บางส่วน";
    StatusNeedsAdmin: "Needs Admin", "Perlu Admin", "ต้องใช้สิทธิ์ผู้ดูแล";
    StatusUnsupported: "Not available", "Tidak tersedia", "ไม่พร้อมใช้งาน";
    StatusFailed: "Failed", "Gagal", "ล้มเหลว";
    PrivilegeStandard: "Standard User", "Pengguna Standar", "ผู้ใช้มาตรฐาน";
    PrivilegeAdmin: "Administrator", "Administrator", "ผู้ดูแลระบบ";

    // --- Compared metrics ------------------------------------------------------------------
    MetricBootDuration: "Boot Duration", "Durasi Boot", "เวลาเริ่มระบบ";
    MetricStartupItems: "Enabled Startup Items", "Item Startup Aktif", "รายการเริ่มต้นที่เปิดอยู่";
    MetricCommitCharge: "Commit Charge", "Commit Charge", "Commit Charge";
    MetricHardFaults: "Hard Page Faults", "Hard Page Fault", "Hard Page Fault";
    MetricReclaimable: "Reclaimable Cache/Temp", "Cache/File Sementara yang Bisa Dibersihkan", "แคช/ไฟล์ชั่วคราวที่ล้างได้";
    MetricKernelLatency: "Kernel DPC + ISR Overhead", "Overhead DPC + ISR Kernel", "ภาระ DPC + ISR ของเคอร์เนล";
    MetricTimerResolution: "System Timer Resolution", "Resolusi Timer Sistem", "ความละเอียดตัวจับเวลา";
    MetricBatteryHealth: "Battery Health", "Kesehatan Baterai", "สุขภาพแบตเตอรี่";

    // --- Exported reports ------------------------------------------------------------------
    EvidenceThreshold: "threshold", "ambang", "เกณฑ์";
    ReportTitle: "WinVerdict Performance Audit Report", "Laporan Audit Performa WinVerdict", "รายงานตรวจสอบประสิทธิภาพ WinVerdict";
    ReportOverall: "Overall Verdict", "Verdict Keseluruhan", "ผลสรุปโดยรวม";
    ReportCapturedAt: "Captured At (UTC)", "Diambil Pada (UTC)", "บันทึกเมื่อ (UTC)";
    ReportPrivilege: "Privilege Mode", "Mode Hak Akses", "โหมดสิทธิ์";
    ReportOs: "OS", "OS", "ระบบปฏิบัติการ";
    ReportHost: "Host", "Host", "เครื่อง";
    ReportDomainScores: "Domain Scores", "Skor per Domain", "คะแนนแต่ละด้าน";
    ReportColDomain: "Domain", "Domain", "ด้าน";
    ReportColStatus: "Status", "Status", "สถานะ";
    ReportColScore: "Score", "Skor", "คะแนน";
    ReportColNotes: "Notes", "Catatan", "หมายเหตุ";
    ReportVerdicts: "Diagnostic Verdicts", "Verdict Diagnostik", "ผลการวินิจฉัย";
    ReportNoFindings: "No performance bottlenecks detected in the evaluated domains.", "Tidak ada hambatan performa yang terdeteksi pada domain yang dievaluasi.", "ไม่พบคอขวดด้านประสิทธิภาพในด้านที่ตรวจ";
    ReportEvidence: "Evidence", "Bukti", "หลักฐาน";
    ReportRecommendation: "Recommendation", "Rekomendasi", "คำแนะนำ";

    // --- Remediation: actions, previews and journal ----------------------------------------
    FixCleanTitle: "Clean {0}", "Bersihkan {0}", "ล้าง {0}";
    FixCleanSummary: "Removes {0} temporary/cache file(s) totaling {1} inside `{2}`. Files in use by running apps are skipped.", "Menghapus {0} file sementara/cache berukuran total {1} di `{2}`. File yang sedang dipakai aplikasi akan dilewati.", "ลบไฟล์ชั่วคราว/แคช {0} ไฟล์ รวม {1} ใน `{2}` โดยข้ามไฟล์ที่แอปกำลังใช้งาน";
    FixCleanRecentKept: "{0} file(s) created or changed in the last 24 hours are kept, because running installers may still need them.", "{0} file yang dibuat atau diubah dalam 24 jam terakhir dipertahankan karena mungkin masih dibutuhkan installer yang berjalan.", "เก็บไฟล์ {0} ไฟล์ ที่สร้างหรือแก้ไขใน 24 ชั่วโมงล่าสุดไว้ เพราะตัวติดตั้งที่ทำงานอยู่อาจยังต้องใช้";
    FixCleanWarning: "Deleted cache/temporary files cannot be restored via the Undo Journal. Windows and apps recreate the caches they need.", "File cache/sementara yang dihapus tidak dapat dipulihkan lewat Jurnal Undo. Windows dan aplikasi membuat ulang cache yang diperlukan.", "ไฟล์แคช/ชั่วคราวที่ลบแล้ว กู้คืนผ่านบันทึกการย้อนกลับไม่ได้ แต่ Windows และแอปจะสร้างแคชที่จำเป็นขึ้นใหม่เอง";
    FixCleanDone: "Removed {0} file(s), {1} reclaimed, {2} skipped because they are in use or recent.", "Menghapus {0} file, {1} dibebaskan, {2} dilewati karena sedang dipakai atau masih baru.", "ลบแล้ว {0} ไฟล์ ได้พื้นที่คืน {1} และข้าม {2} ไฟล์ ที่กำลังใช้งานหรือเพิ่งสร้าง";
    FixRecycleTitle: "Empty Windows Recycle Bin", "Kosongkan Recycle Bin Windows", "ล้างถังรีไซเคิลของ Windows";
    FixRecycleSummary: "Permanently deletes about {0} across {1} item(s) in the Recycle Bin of every drive.", "Menghapus permanen sekitar {0} dari {1} item di Recycle Bin semua drive.", "ลบถาวรประมาณ {0} จาก {1} รายการ ในถังรีไซเคิลของทุกไดรฟ์";
    FixRecycleWarning: "Emptying the Recycle Bin is permanent and cannot be rolled back.", "Pengosongan Recycle Bin bersifat permanen dan tidak dapat dibatalkan.", "การล้างถังรีไซเคิลเป็นการลบถาวร และย้อนกลับไม่ได้";
    FixRecycleDone: "Emptied the Recycle Bin (about {0} across {1} item(s)).", "Recycle Bin dikosongkan (sekitar {0} dari {1} item).", "ล้างถังรีไซเคิลแล้ว (ประมาณ {0} จาก {1} รายการ)";
    FixStartupDisableTitle: "Disable Startup App: {0}", "Nonaktifkan Aplikasi Startup: {0}", "ปิดแอปเริ่มต้น: {0}";
    FixStartupEnableTitle: "Enable Startup App: {0}", "Aktifkan Aplikasi Startup: {0}", "เปิดแอปเริ่มต้น: {0}";
    FixStartupSummary: "Sets the Windows StartupApproved flag of `{0}` for the current user, exactly like Task Manager. The Run entry itself is not deleted.", "Mengatur flag StartupApproved Windows untuk `{0}` pada pengguna saat ini, persis seperti Task Manager. Entri Run tidak dihapus.", "ตั้งค่าแฟล็ก StartupApproved ของ `{0}` สำหรับผู้ใช้ปัจจุบัน แบบเดียวกับ Task Manager โดยไม่ลบรายการ Run";
    FixStartupDone: "Startup state updated. The previous state is stored in the Undo Journal.", "Status startup diperbarui. Status sebelumnya tersimpan di Jurnal Undo.", "อัปเดตสถานะแอปเริ่มต้นแล้ว และเก็บสถานะเดิมไว้ในบันทึกการย้อนกลับ";
    FixWslTitle: "Configure WSL2 Memory Cap ({0} GB, {1} reclaim)", "Atur Batas Memori WSL2 ({0} GB, reclaim {1})", "ตั้งขีดจำกัดหน่วยความจำ WSL2 ({0} GB, reclaim แบบ {1})";
    FixWslSummary: "Updates `{0}` to cap the WSL2 VM. Unrelated settings are kept, and the previous content is stored in the Undo Journal.", "Memperbarui `{0}` untuk membatasi VM WSL2. Pengaturan lain dipertahankan dan isi sebelumnya disimpan di Jurnal Undo.", "อัปเดต `{0}` เพื่อจำกัดหน่วยความจำของ VM WSL2 โดยคงการตั้งค่าอื่นไว้ และเก็บเนื้อหาเดิมในบันทึกการย้อนกลับ";
    FixWslWarning: "Takes effect after the next WSL2 restart (`wsl --shutdown`).", "Berlaku setelah WSL2 dimulai ulang (`wsl --shutdown`).", "มีผลหลังจากเริ่ม WSL2 ใหม่ครั้งถัดไป (`wsl --shutdown`)";
    FixWslDone: "The .wslconfig file was updated. The previous content is stored in the Undo Journal.", "File .wslconfig diperbarui. Isi sebelumnya tersimpan di Jurnal Undo.", "อัปเดตไฟล์ .wslconfig แล้ว และเก็บเนื้อหาเดิมไว้ในบันทึกการย้อนกลับ";
    FixFilesTitle: "Move {0} file(s) to the Recycle Bin", "Pindahkan {0} file ke Recycle Bin", "ย้าย {0} ไฟล์ ไปที่ถังรีไซเคิล";
    FixFilesSummary: "Moves the {0} file(s) listed below ({1}) to the Recycle Bin.", "Memindahkan {0} file di bawah ini ({1}) ke Recycle Bin.", "ย้าย {0} ไฟล์ ตามรายการด้านล่าง ({1}) ไปที่ถังรีไซเคิล";
    FixFilesWarning: "The space becomes free only when you empty the Recycle Bin. Until then the files can be restored.", "Ruang baru benar-benar bebas setelah Anda mengosongkan Recycle Bin. Sebelum itu, file masih dapat dipulihkan.", "พื้นที่จะว่างจริงเมื่อคุณล้างถังรีไซเคิลเท่านั้น ก่อนหน้านั้นยังกู้คืนไฟล์ได้";
    FixFilesSkipped: "{0} file(s) are left out because they, or the copy to keep, changed since the analysis.", "{0} file tidak disertakan karena file itu, atau salinan yang harus dipertahankan, berubah sejak analisis.", "ไม่รวม {0} ไฟล์ เพราะไฟล์นั้นหรือสำเนาที่ต้องเก็บไว้ เปลี่ยนไปหลังการวิเคราะห์";
    FixFilesDone: "Moved {0} file(s) ({1}) to the Recycle Bin, {2} skipped.", "Memindahkan {0} file ({1}) ke Recycle Bin, {2} dilewati.", "ย้าย {0} ไฟล์ ({1}) ไปที่ถังรีไซเคิลแล้ว ข้าม {2} ไฟล์";
    FixRolledBack: "The previous state was restored.", "Status sebelumnya telah dipulihkan.", "กู้คืนสถานะเดิมแล้ว";
    FixRestorePointDone: "Created Windows System Restore Point #{0}.", "Titik Pemulihan Sistem Windows #{0} dibuat.", "สร้างจุดคืนค่าระบบของ Windows #{0} แล้ว";

    // --- Remediation: errors ---------------------------------------------------------------
    ErrOutsideAllowlist: "Refusing to clean `{0}`: it is not on the list of vetted cache folders.", "Menolak membersihkan `{0}`: tidak ada dalam daftar folder cache yang disetujui.", "ปฏิเสธการล้าง `{0}` เพราะไม่อยู่ในรายการโฟลเดอร์แคชที่ตรวจสอบแล้ว";
    ErrDirectoryUnavailable: "Folder is missing or cannot be read: {0}", "Folder tidak ada atau tidak dapat dibaca: {0}", "ไม่พบโฟลเดอร์ หรืออ่านไม่ได้: {0}";
    ErrRecycleBin: "Windows could not empty the Recycle Bin: {0}", "Windows tidak dapat mengosongkan Recycle Bin: {0}", "Windows ล้างถังรีไซเคิลไม่ได้: {0}";
    ErrRecycleProtected: "Refusing to delete `{0}`: it belongs to Windows or to an application.", "Menolak menghapus `{0}`: file ini milik Windows atau aplikasi.", "ปฏิเสธการลบ `{0}` เพราะเป็นไฟล์ของ Windows หรือแอป";
    ErrRecycleKeepOne: "At least one copy must remain. Clear one selection in the group of `{0}`.", "Minimal satu salinan harus tersisa. Hapus satu centang pada grup `{0}`.", "ต้องเหลืออย่างน้อยหนึ่งสำเนา โปรดยกเลิกการเลือกหนึ่งไฟล์ในกลุ่มของ `{0}`";
    ErrRecycleTooMany: "Select at most {0} files at a time.", "Pilih maksimal {0} file sekaligus.", "เลือกได้ไม่เกิน {0} ไฟล์ต่อครั้ง";
    ErrRecycleChanged: "The selected files changed or no longer exist. Analyze the folder again.", "File yang dipilih sudah berubah atau tidak ada lagi. Analisis ulang folder ini.", "ไฟล์ที่เลือกเปลี่ยนไปหรือไม่มีแล้ว โปรดวิเคราะห์โฟลเดอร์ใหม่";
    ErrRecycleUnavailable: "Nothing was deleted: `{0}` has no usable Recycle Bin, so the files could not be restored.", "Tidak ada yang dihapus: `{0}` tidak memiliki Recycle Bin yang dapat dipakai sehingga file tidak akan bisa dipulihkan.", "ไม่ได้ลบไฟล์ใด เพราะ `{0}` ไม่มีถังรีไซเคิลที่ใช้ได้ จึงจะกู้คืนไฟล์ไม่ได้";
    ErrRecycleFull: "Nothing was deleted: the files do not fit into the Recycle Bin of {0}. Select fewer files or empty it first.", "Tidak ada yang dihapus: file tidak muat di Recycle Bin {0}. Pilih lebih sedikit file atau kosongkan dulu.", "ไม่ได้ลบไฟล์ใด เพราะถังรีไซเคิลของ {0} มีที่ไม่พอ โปรดเลือกไฟล์ให้น้อยลงหรือล้างถังก่อน";
    ErrRecycleFailed: "No file could be moved to the Recycle Bin. It may be in use or need Administrator mode: {0}", "Tidak ada file yang dapat dipindahkan ke Recycle Bin. File mungkin sedang dipakai atau memerlukan mode Administrator: {0}", "ย้ายไฟล์ไปที่ถังรีไซเคิลไม่ได้ ไฟล์อาจกำลังใช้งานหรือต้องใช้โหมดผู้ดูแลระบบ: {0}";
    ErrRecycleRestore: "Not every file could be restored, such as `{0}`. It may have left the Recycle Bin, or its old location is taken.", "Tidak semua file dapat dipulihkan, misalnya `{0}`. File mungkin sudah tidak ada di Recycle Bin, atau lokasi lamanya sudah terisi.", "กู้คืนไฟล์ได้ไม่ครบ เช่น `{0}` ไฟล์อาจไม่อยู่ในถังรีไซเคิลแล้ว หรือมีไฟล์อื่นอยู่ในตำแหน่งเดิม";
    ErrRunEntryMissing: "The startup entry `{0}` no longer exists. Scan again to refresh the list.", "Entri startup `{0}` sudah tidak ada. Pindai ulang untuk memperbarui daftar.", "ไม่มีรายการเริ่มต้น `{0}` แล้ว โปรดสแกนใหม่เพื่ออัปเดตรายการ";
    ErrRegistry: "Registry access failed: {0}", "Akses registry gagal: {0}", "เข้าถึงรีจิสทรีไม่สำเร็จ: {0}";
    ErrWslUnreadable: "The existing .wslconfig cannot be read safely, so it was left unchanged: {0}", ".wslconfig yang ada tidak dapat dibaca dengan aman sehingga tidak diubah: {0}", "อ่าน .wslconfig ที่มีอยู่อย่างปลอดภัยไม่ได้ จึงไม่ได้แก้ไข: {0}";
    ErrWriteFile: "Could not write the file: {0}", "Tidak dapat menulis file: {0}", "เขียนไฟล์ไม่ได้: {0}";
    ErrPreviewStale: "The system changed since this preview was created. Create a new preview first.", "Sistem berubah sejak pratinjau ini dibuat. Buat pratinjau baru terlebih dahulu.", "ระบบเปลี่ยนไปหลังจากสร้างตัวอย่างนี้ โปรดสร้างตัวอย่างใหม่ก่อน";
    ErrJournal: "The Undo Journal could not be saved: {0}", "Jurnal Undo tidak dapat disimpan: {0}", "บันทึกการย้อนกลับไม่สำเร็จ: {0}";
    ErrEntryUnknown: "This journal entry no longer exists.", "Entri jurnal ini sudah tidak ada.", "ไม่มีรายการบันทึกนี้แล้ว";
    ErrAlreadyRolledBack: "This action has already been rolled back.", "Tindakan ini sudah dibatalkan sebelumnya.", "ย้อนกลับการดำเนินการนี้ไปแล้ว";
    ErrNotReversible: "This action cannot be rolled back.", "Tindakan ini tidak dapat dibatalkan.", "ย้อนกลับการดำเนินการนี้ไม่ได้";
    ErrRollbackPath: "Refusing to restore `{0}`: it is not the .wslconfig of the current user.", "Menolak memulihkan `{0}`: bukan .wslconfig milik pengguna saat ini.", "ปฏิเสธการกู้คืน `{0}` เพราะไม่ใช่ .wslconfig ของผู้ใช้ปัจจุบัน";
    ErrRestoreNeedsAdmin: "Creating a restore point requires Administrator mode.", "Membuat titik pemulihan memerlukan mode Administrator.", "การสร้างจุดคืนค่าต้องใช้โหมดผู้ดูแลระบบ";
    ErrRestoreDisabled: "System Protection is turned off on this PC.", "Perlindungan Sistem dinonaktifkan pada PC ini.", "ปิดการป้องกันระบบอยู่บนพีซีเครื่องนี้";
    ErrRestoreThrottled: "Windows did not create a new restore point. By default it creates at most one every 24 hours.", "Windows tidak membuat titik pemulihan baru. Secara default, maksimal satu dibuat setiap 24 jam.", "Windows ไม่ได้สร้างจุดคืนค่าใหม่ เพราะค่าเริ่มต้นจะสร้างได้ไม่เกินหนึ่งจุดทุก 24 ชั่วโมง";
    ErrRestoreFailed: "Windows could not create a restore point: {0}", "Windows tidak dapat membuat titik pemulihan: {0}", "Windows สร้างจุดคืนค่าไม่ได้: {0}";
    ErrUnsupported: "This action is only available on Windows.", "Tindakan ini hanya tersedia di Windows.", "การดำเนินการนี้ใช้ได้เฉพาะบน Windows";

    // --- Reclaimable storage buckets -------------------------------------------------------
    BucketUserTemp: "User Temporary Files", "File Sementara Pengguna", "ไฟล์ชั่วคราวของผู้ใช้";
    BucketWindowsTemp: "Windows Temp", "Temp Windows", "Temp ของ Windows";
    BucketWindowsUpdate: "Windows Update Download Cache", "Cache Unduhan Windows Update", "แคชดาวน์โหลดของ Windows Update";
    BucketMinidumps: "Kernel Minidumps", "Minidump Kernel", "Minidump ของเคอร์เนล";
    BucketCrashDumps: "Application Crash Dumps", "Crash Dump Aplikasi", "Crash dump ของแอป";
    BucketDxCache: "DirectX Shader Cache", "Cache Shader DirectX", "แคชเชเดอร์ DirectX";
    BucketNvidiaCache: "NVIDIA DX Shader Cache", "Cache Shader DX NVIDIA", "แคชเชเดอร์ DX ของ NVIDIA";
    BucketAmdCache: "AMD DX Shader Cache", "Cache Shader DX AMD", "แคชเชเดอร์ DX ของ AMD";
    BucketNpm: "npm Cache", "Cache npm", "แคช npm";
    BucketPip: "pip Cache", "Cache pip", "แคช pip";
    BucketCargo: "Cargo Registry Cache", "Cache Registry Cargo", "แคชรีจิสทรีของ Cargo";
    BucketNuget: "NuGet Package Folder", "Folder Paket NuGet", "โฟลเดอร์แพ็กเกจ NuGet";
    BucketRecycleBin: "Recycle Bin", "Recycle Bin", "ถังรีไซเคิล";

    // --- Navigation and toolbar ------------------------------------------------------------
    NavOverview: "Overview", "Ringkasan", "ภาพรวม";
    NavFindings: "Findings Explorer", "Penjelajah Temuan", "ผลการวินิจฉัย";
    NavLive: "Live Monitor", "Monitor Langsung", "มอนิเตอร์สด";
    NavForensics: "System Forensics", "Forensik Sistem", "ข้อมูลเชิงลึกของระบบ";
    NavTrends: "History & Trends", "Riwayat & Tren", "ประวัติและแนวโน้ม";
    NavSearch: "File Search", "Cari File", "ค้นหาไฟล์";
    NavStorage: "Storage Analyzer", "Analisis Penyimpanan", "วิเคราะห์พื้นที่จัดเก็บ";
    NavRemediate: "Safe Remediator", "Perbaikan Aman", "แก้ไขอย่างปลอดภัย";
    NavCompare: "Compare & Export", "Bandingkan & Ekspor", "เปรียบเทียบและส่งออก";
    NavFooter: "Read-only audit. Fixes are opt-in.", "Audit hanya-baca. Perbaikan bersifat opsional.", "ตรวจแบบอ่านอย่างเดียว การแก้ไขเป็นทางเลือก";
    NavLastScan: "Last scan: {0}", "Pindai terakhir: {0}", "สแกนล่าสุด: {0}";
    WindowTitle: "Windows 11 Performance Auditor", "Auditor Performa Windows 11", "เครื่องมือตรวจประสิทธิภาพ Windows 11";
    BarRelaunch: "Relaunch as Admin", "Buka sebagai Admin", "เปิดใหม่แบบผู้ดูแล";
    BarRelaunchHint: "Optional: unlocks drive temperatures, boot event logs and details of protected processes.", "Opsional: membuka suhu drive, log event boot, dan detail proses yang dilindungi.", "ทางเลือก: เพื่ออ่านอุณหภูมิไดรฟ์ บันทึกการเริ่มระบบ และรายละเอียดของโปรเซสที่ถูกป้องกัน";
    BarQuickScan: "Quick Scan", "Pindai Cepat", "สแกนด่วน";
    BarQuickScanHint: "Read-only audit of all 9 domains with a short process sample.", "Audit hanya-baca 9 domain dengan sampel proses singkat.", "ตรวจทั้ง 9 ด้านแบบอ่านอย่างเดียว ด้วยการสุ่มโปรเซสช่วงสั้น";
    BarFullScan: "Full Scan", "Pindai Penuh", "สแกนเต็ม";
    BarFullScanHint: "Longer process and disk sample, plus developer caches (npm, pip, Cargo, NuGet).", "Sampel proses dan disk lebih lama, plus cache developer (npm, pip, Cargo, NuGet).", "สุ่มโปรเซสและดิสก์นานขึ้น พร้อมตรวจแคชของนักพัฒนา (npm, pip, Cargo, NuGet)";
    BarSettings: "Settings", "Pengaturan", "ตั้งค่า";
    BarThemeLight: "Light theme", "Tema terang", "ธีมสว่าง";
    BarThemeDark: "Dark theme", "Tema gelap", "ธีมมืด";
    Cancel: "Cancel", "Batal", "ยกเลิก";
    Dismiss: "Dismiss", "Tutup", "ปิด";
    ScanStarting: "Starting scan...", "Memulai pemindaian...", "กำลังเริ่มสแกน...";
    ScanProbing: "[{0}/{1}] {2}", "[{0}/{1}] {2}", "[{0}/{1}] {2}";
    ScanEvaluating: "Evaluating rules...", "Mengevaluasi aturan...", "กำลังประเมินผล...";
    ScanCancelling: "Cancelling...", "Membatalkan...", "กำลังยกเลิก...";
    ScanFailed: "Scan failed: {0}", "Pemindaian gagal: {0}", "สแกนไม่สำเร็จ: {0}";

    // --- Settings menu ---------------------------------------------------------------------
    SetTray: "Keep running in the system tray", "Tetap berjalan di system tray", "ทำงานต่อในถาดระบบ";
    SetTrayHint: "Closing or minimizing the window hides it in the tray. Use the tray icon to reopen or quit.", "Menutup atau meminimalkan jendela akan menyembunyikannya ke tray. Pakai ikon tray untuk membuka lagi atau keluar.", "เมื่อปิดหรือย่อหน้าต่าง แอปจะซ่อนในถาดระบบ ใช้ไอคอนในถาดเพื่อเปิดอีกครั้งหรือออกจากแอป";
    SetNotify: "Notify about severe problems", "Beri tahu bila ada masalah berat", "แจ้งเตือนเมื่อพบปัญหารุนแรง";
    SetNotifyHint: "Checks drive temperature (Administrator mode only) and memory thrashing twice a minute.", "Memeriksa suhu drive (hanya mode Administrator) dan memory thrashing dua kali per menit.", "ตรวจอุณหภูมิไดรฟ์ (เฉพาะโหมดผู้ดูแลระบบ) และภาวะหน่วยความจำไม่พอ นาทีละสองครั้ง";
    SetHistory: "Scan history", "Riwayat pemindaian", "ประวัติการสแกน";
    SetHistoryOff: "Off", "Nonaktif", "ปิด";
    SetHistoryKeep: "Keep last {0}", "Simpan {0} terakhir", "เก็บ {0} ครั้งล่าสุด";
    SetSaveFailed: "Settings could not be saved: {0}", "Pengaturan tidak dapat disimpan: {0}", "บันทึกการตั้งค่าไม่สำเร็จ: {0}";
    TrayFailed: "The tray icon could not be created.", "Ikon tray tidak dapat dibuat.", "สร้างไอคอนในถาดระบบไม่ได้";
    TrayOpen: "Open WinVerdict", "Buka WinVerdict", "เปิด WinVerdict";
    TrayQuit: "Quit", "Keluar", "ออก";
    AlertDriveTitle: "Drive temperature {0} °C", "Suhu drive {0} °C", "อุณหภูมิไดรฟ์ {0} °C";
    AlertDriveBody: "NVMe drives slow down above about 70 °C. Check airflow and the heatsink.", "Drive NVMe melambat di atas sekitar 70 °C. Periksa aliran udara dan heatsink.", "ไดรฟ์ NVMe จะลดความเร็วเมื่อร้อนเกินประมาณ 70 °C โปรดตรวจการระบายอากาศและฮีตซิงก์";
    AlertMemoryTitle: "Windows is running out of RAM", "Windows kehabisan RAM", "RAM ของ Windows ใกล้หมด";
    AlertMemoryBody: "Memory is {0}% full and Windows reads {1} pages per second back from disk. Close large applications.", "Memori terisi {0}% dan Windows membaca kembali {1} page per detik dari disk. Tutup aplikasi besar.", "ใช้หน่วยความจำไป {0}% และ Windows อ่านข้อมูลกลับจากดิสก์ {1} เพจต่อวินาที โปรดปิดแอปขนาดใหญ่";

    // --- Shared ----------------------------------------------------------------------------
    NoReportTitle: "No audit report yet", "Belum ada laporan audit", "ยังไม่มีรายงานการตรวจ";
    NoReportBody: "Run a Quick Scan or Full Scan from the toolbar. Scans only read data.", "Jalankan Pindai Cepat atau Pindai Penuh dari toolbar. Pemindaian hanya membaca data.", "กดสแกนด่วนหรือสแกนเต็มที่แถบเครื่องมือ การสแกนจะอ่านข้อมูลเท่านั้น";
    Scanning: "Analyzing your system...", "Menganalisis sistem Anda...", "กำลังวิเคราะห์ระบบของคุณ...";
    Unavailable: "This data is not available.", "Data ini tidak tersedia.", "ไม่มีข้อมูลส่วนนี้";
    NotAvailable: "N/A", "N/A", "ไม่มี";
    Enabled: "Enabled", "Aktif", "เปิด";
    Disabled: "Disabled", "Nonaktif", "ปิด";
    ColName: "Name", "Nama", "ชื่อ";
    ColStatus: "Status", "Status", "สถานะ";
    ColPath: "Path", "Path", "พาธ";
    ColType: "Type", "Jenis", "ประเภท";
    ColSize: "Size", "Ukuran", "ขนาด";
    ColAction: "Action", "Tindakan", "ดำเนินการ";
    ColProcess: "Process", "Proses", "โปรเซส";
    ColHandles: "Handles", "Handle", "แฮนเดิล";
    ColPrivateRam: "Private RAM", "RAM Privat", "RAM ส่วนตัว";
    ColDiskIo: "Disk I/O", "I/O Disk", "I/O ดิสก์";
    SortBy: "Sort by:", "Urutkan:", "เรียงตาม:";

    // --- Overview --------------------------------------------------------------------------
    OvTitle: "Windows 11 Performance Verdict", "Verdict Performa Windows 11", "ผลสรุปประสิทธิภาพ Windows 11";
    OvUptime: "Uptime: {0} h", "Uptime: {0} jam", "เปิดเครื่องมา {0} ชม.";
    OvRamLoad: "RAM: {0} ({1}% used)", "RAM: {0} (terpakai {1}%)", "RAM: {0} (ใช้ไป {1}%)";
    OvLastBoot: "Last boot: {0}", "Boot terakhir: {0}", "เริ่มระบบล่าสุด: {0}";
    OvBattery: "Battery: {0}%", "Baterai: {0}%", "แบตเตอรี่: {0}%";
    OvBatteryHealth: "Battery: {0}%, health {1}%", "Baterai: {0}%, kesehatan {1}%", "แบตเตอรี่: {0}% สุขภาพ {1}%";
    OvCopySummary: "Copy Summary", "Salin Ringkasan", "คัดลอกสรุป";
    OvCopySummaryHint: "Copies hardware and verdicts as anonymized Markdown for forums or support tickets.", "Menyalin perangkat keras dan verdict sebagai Markdown anonim untuk forum atau tiket dukungan.", "คัดลอกข้อมูลฮาร์ดแวร์และผลวินิจฉัยเป็น Markdown แบบไม่ระบุตัวตน สำหรับโพสต์ในฟอรัมหรือแจ้งปัญหา";
    OvCopied: "Anonymized summary copied to the clipboard.", "Ringkasan anonim disalin ke clipboard.", "คัดลอกสรุปแบบไม่ระบุตัวตนไปยังคลิปบอร์ดแล้ว";
    OvMatrix: "Diagnostic Domains", "Domain Diagnostik", "ด้านที่ตรวจวินิจฉัย";
    OvNoIssues: "No issues", "Tidak ada masalah", "ไม่พบปัญหา";
    OvViewFindings: "View findings ({0})", "Lihat temuan ({0})", "ดูผลที่พบ ({0})";
    OvNotScored: "Not scored", "Tidak dinilai", "ไม่มีคะแนน";
    OvTop: "Top Priorities", "Prioritas Utama", "สิ่งที่ควรแก้ก่อน";
    OvOpenFindings: "Open Findings Explorer", "Buka Penjelajah Temuan", "เปิดหน้าผลการวินิจฉัย";
    OvInspect: "Inspect ->", "Periksa ->", "ตรวจดู ->";
    Points: "-{0} pts", "-{0} poin", "-{0} คะแนน";

    // --- Findings --------------------------------------------------------------------------
    FiSearch: "Search:", "Cari:", "ค้นหา:";
    FiSearchHint: "Rule ID, process, path or keyword", "ID aturan, proses, path, atau kata kunci", "รหัสกฎ โปรเซส พาธ หรือคำค้น";
    FiSeverity: "Severity:", "Tingkat:", "ระดับ:";
    FiDomain: "Domain:", "Domain:", "ด้าน:";
    FiAll: "All", "Semua", "ทั้งหมด";
    FiShowing: "Showing {0} of {1} finding(s)", "Menampilkan {0} dari {1} temuan", "แสดง {0} จาก {1} รายการ";
    FiNoMatch: "No findings match the current filter.", "Tidak ada temuan yang cocok dengan filter.", "ไม่มีรายการที่ตรงกับตัวกรอง";
    FiNoImpact: "No score impact", "Tidak memengaruhi skor", "ไม่มีผลต่อคะแนน";
    FiOpenSetting: "Open Windows Settings", "Buka Pengaturan Windows", "เปิดการตั้งค่า Windows";
    FiPreviewFix: "Preview Safe Fix ->", "Pratinjau Perbaikan Aman ->", "ดูตัวอย่างการแก้ไข ->";
    FiPreviewFixHint: "Opens the Safe Remediator with a dry-run preview. Nothing changes until you confirm.", "Membuka Perbaikan Aman dengan pratinjau dry-run. Tidak ada yang berubah sebelum Anda konfirmasi.", "เปิดหน้าแก้ไขอย่างปลอดภัยพร้อมตัวอย่างแบบ dry-run จะไม่มีอะไรเปลี่ยนจนกว่าคุณจะยืนยัน";
    FiNoFixTarget: "Nothing here can be changed safely for the current user. Review the listed items manually.", "Tidak ada yang dapat diubah dengan aman untuk pengguna ini. Tinjau item secara manual.", "ไม่มีรายการที่แก้ไขอย่างปลอดภัยได้สำหรับผู้ใช้ปัจจุบัน โปรดตรวจดูรายการด้วยตนเอง";

    // --- Live monitor ----------------------------------------------------------------------
    LvIntro: "Counters refresh every second and processes every two seconds. Sampling stops when you leave this tab.", "Counter diperbarui tiap detik dan proses tiap dua detik. Pengambilan sampel berhenti saat Anda meninggalkan tab ini.", "ตัวนับอัปเดตทุกวินาที และโปรเซสทุกสองวินาที การเก็บข้อมูลจะหยุดเมื่อออกจากแท็บนี้";
    LvWarmup: "Collecting the first sample...", "Mengumpulkan sampel pertama...", "กำลังเก็บตัวอย่างแรก...";
    LvCpu: "CPU Utilization", "Penggunaan CPU", "การใช้ CPU";
    LvCpuFreq: "Frequency: {0}% of max", "Frekuensi: {0}% dari maks", "ความถี่: {0}% ของค่าสูงสุด";
    LvMemory: "Memory Load", "Beban Memori", "การใช้หน่วยความจำ";
    LvFaults: "Hard faults: {0}/s", "Hard fault: {0}/dtk", "Hard fault: {0}/วิ";
    LvDiskLatency: "Slowest Disk", "Disk Paling Lambat", "ดิสก์ที่ช้าที่สุด";
    LvDiskRw: "Read {0} ms, write {1} ms", "Baca {0} ms, tulis {1} ms", "อ่าน {0} ms เขียน {1} ms";
    LvQueue: "Disk Queue", "Antrean Disk", "คิวดิสก์";
    LvQueueSub: "Pending requests, all disks", "Permintaan tertunda, semua disk", "คำขอที่รออยู่ รวมทุกดิสก์";
    LvDpcSub: "DPC {0}%, ISR {1}%", "DPC {0}%, ISR {1}%", "DPC {0}%, ISR {1}%";
    LvPlotCpu: "CPU (%)", "CPU (%)", "CPU (%)";
    LvPlotDpc: "Kernel DPC and Interrupt Time (%)", "Waktu DPC dan Interrupt Kernel (%)", "เวลา DPC และอินเทอร์รัปต์ของเคอร์เนล (%)";
    LvPlotFaults: "Hard Page Faults (reads/s)", "Hard Page Fault (baca/dtk)", "Hard page fault (ครั้ง/วิ)";
    LvPlotDisk: "Disk Latency (ms)", "Latensi Disk (ms)", "ความหน่วงดิสก์ (ms)";
    LvSeriesUtil: "Utilization", "Penggunaan", "การใช้งาน";
    LvSeriesFreq: "Frequency", "Frekuensi", "ความถี่";
    LvSeriesRead: "Read", "Baca", "อ่าน";
    LvSeriesWrite: "Write", "Tulis", "เขียน";
    LvProcesses: "Processes (live, top {0} of {1})", "Proses (langsung, {0} teratas dari {1})", "โปรเซส (สด, {0} อันดับแรกจาก {1})";

    // --- Forensics -------------------------------------------------------------------------
    FoTabBoot: "Boot & Persistence", "Boot & Persistensi", "การเริ่มระบบ";
    FoTabShell: "Shell Extensions", "Ekstensi Shell", "ส่วนขยาย Explorer";
    FoTabStorage: "Storage", "Penyimpanan", "ที่เก็บข้อมูล";
    FoTabMemory: "Memory", "Memori", "หน่วยความจำ";
    FoTabKernel: "Kernel & GPU", "Kernel & GPU", "เคอร์เนลและ GPU";
    FoTabPower: "Power & Network", "Daya & Jaringan", "พลังงานและเครือข่าย";
    FoBootTotal: "Total Boot Time", "Total Waktu Boot", "เวลาเริ่มระบบทั้งหมด";
    FoBootMain: "Main Path", "Jalur Utama", "ช่วงหลัก";
    FoBootMainSub: "Kernel, services, sign-in", "Kernel, layanan, masuk", "เคอร์เนล บริการ และลงชื่อเข้าใช้";
    FoBootPost: "After Sign-In", "Setelah Masuk", "หลังลงชื่อเข้าใช้";
    FoBootPostSub: "Desktop and startup apps", "Desktop dan aplikasi startup", "เดสก์ท็อปและแอปเริ่มต้น";
    FoStartupActive: "Active Startup Entries", "Entri Startup Aktif", "รายการเริ่มต้นที่เปิดอยู่";
    FoStartupSub: "{0} total, {1} third-party services", "{0} total, {1} layanan pihak ketiga", "ทั้งหมด {0} และบริการภายนอก {1}";
    FoCulprits: "Applications That Delayed Boot (Event ID 101, 30 days)", "Aplikasi yang Memperlambat Boot (Event ID 101, 30 hari)", "แอปที่ทำให้เริ่มระบบช้า (Event ID 101, 30 วัน)";
    FoCulpritsNone: "No boot delays were recorded.", "Tidak ada keterlambatan boot yang tercatat.", "ไม่มีบันทึกความล่าช้าในการเริ่มระบบ";
    FoColDelay: "Added Delay", "Tambahan Waktu", "เวลาที่เพิ่ม";
    FoColTotal: "Total Time", "Total Waktu", "เวลารวม";
    FoStartupItems: "Startup Entries", "Entri Startup", "รายการเริ่มต้น";
    FoColSource: "Source", "Sumber", "แหล่งที่มา";
    FoColCommand: "Command", "Perintah", "คำสั่ง";
    FoServices: "Third-Party Auto-Start Services ({0})", "Layanan Otomatis Pihak Ketiga ({0})", "บริการภายนอกที่เริ่มอัตโนมัติ ({0})";
    FoTasks: "Third-Party Scheduled Tasks ({0})", "Tugas Terjadwal Pihak Ketiga ({0})", "งานตามกำหนดเวลาของแอปภายนอก ({0})";
    FoColTrigger: "Trigger", "Pemicu", "ทริกเกอร์";
    FoNone: "None found.", "Tidak ditemukan.", "ไม่พบรายการ";
    FoRunning: "Running", "Berjalan", "ทำงานอยู่";
    FoStopped: "Stopped", "Berhenti", "หยุดแล้ว";
    FoMore: "... and {0} more", "... dan {0} lainnya", "... และอีก {0} รายการ";
    FoShellIntro: "DLLs that Explorer loads for right-click menus and icon overlays. This list is read-only.", "DLL yang dimuat Explorer untuk menu klik kanan dan overlay ikon. Daftar ini hanya-baca.", "DLL ที่ Explorer โหลดสำหรับเมนูคลิกขวาและไอคอนซ้อนทับ รายการนี้อ่านได้อย่างเดียว";
    FoShellMenus: "Third-Party Context Menus", "Menu Konteks Pihak Ketiga", "เมนูคลิกขวาของแอปภายนอก";
    FoShellMenusSub: "{0} registered in total", "{0} terdaftar secara total", "ลงทะเบียนทั้งหมด {0}";
    FoShellOverlays: "Icon Overlays", "Overlay Ikon", "ไอคอนซ้อนทับ";
    FoShellOverlaysSub: "Windows uses the first 15", "Windows memakai 15 pertama", "Windows ใช้ 15 รายการแรก";
    FoShellMissing: "Missing DLLs", "DLL Hilang", "DLL ที่หายไป";
    FoShellMissingSub: "Leftover registrations", "Sisa registrasi", "การลงทะเบียนที่ตกค้าง";
    FoShellOnlyThirdParty: "Third-party only", "Hanya pihak ketiga", "เฉพาะแอปภายนอก";
    FoShellContextMenu: "Context menu", "Menu konteks", "เมนูคลิกขวา";
    FoShellIconOverlay: "Icon overlay", "Overlay ikon", "ไอคอนซ้อนทับ";
    FoColVendor: "Vendor", "Vendor", "ผู้พัฒนา";
    FoColScope: "Applies To", "Berlaku Untuk", "ใช้กับ";
    FoVendorUnknown: "Unknown", "Tidak diketahui", "ไม่ทราบ";
    FoShellMissingBadge: "DLL missing", "DLL hilang", "DLL หาย";
    FoVolumes: "Volumes", "Volume", "ไดรฟ์ข้อมูล";
    FoVolumeFree: "{0} free of {1} ({2}%)", "{0} kosong dari {1} ({2}%)", "ว่าง {0} จาก {1} ({2}%)";
    FoOsVolume: "Windows", "Windows", "Windows";
    FoLocalDisk: "Local Disk", "Disk Lokal", "ดิสก์ภายใน";
    FoDrives: "Physical Drives", "Drive Fisik", "ไดรฟ์จริง";
    FoColDrive: "Drive", "Drive", "ไดรฟ์";
    FoColModel: "Model", "Model", "รุ่น";
    FoColBus: "Bus", "Bus", "บัส";
    FoColMedia: "Media", "Media", "ชนิดสื่อ";
    FoColTemp: "Temperature", "Suhu", "อุณหภูมิ";
    FoColLatency: "Latency R / W", "Latensi B / T", "ความหน่วง อ่าน / เขียน";
    FoYes: "Yes", "Ya", "ใช่";
    FoNo: "No", "Tidak", "ไม่";
    FoReclaimable: "Caches & Temporary Files", "Cache & File Sementara", "แคชและไฟล์ชั่วคราว";
    FoFiles: "{0} files", "{0} file", "{0} ไฟล์";
    FoNotCleaned: "Never cleaned by WinVerdict", "Tidak pernah dibersihkan WinVerdict", "WinVerdict จะไม่ลบ";
    FoRam: "Physical RAM", "RAM Fisik", "RAM จริง";
    FoRamFree: "{0} available", "{0} tersedia", "พร้อมใช้ {0}";
    FoPool: "Kernel Non-Paged Pool", "Non-Paged Pool Kernel", "Non-paged pool ของเคอร์เนล";
    FoPoolSub: "Paged: {0}", "Paged: {0}", "Paged: {0}";
    FoHandlesSub: "System handles: {0}", "Handle sistem: {0}", "แฮนเดิลทั้งระบบ: {0}";
    FoDimms: "Memory Modules ({0} of {1} slots)", "Modul Memori ({0} dari {1} slot)", "โมดูลหน่วยความจำ ({0} จาก {1} สล็อต)";
    FoColSlot: "Slot", "Slot", "สล็อต";
    FoColSpeed: "Configured / Rated", "Terpasang / Spesifikasi", "ที่ตั้งไว้ / ตามสเปก";
    FoColMaker: "Manufacturer", "Produsen", "ผู้ผลิต";
    FoOutliers: "Processes With Many Handles or GDI/USER Objects", "Proses dengan Banyak Handle atau Objek GDI/USER", "โปรเซสที่มีแฮนเดิลหรือออบเจ็กต์ GDI/USER มาก";
    FoOutliersNone: "No outliers (more than 5,000 handles or 1,500 GDI/USER objects).", "Tidak ada yang menonjol (lebih dari 5.000 handle atau 1.500 objek GDI/USER).", "ไม่พบโปรเซสที่ผิดปกติ (เกิน 5,000 แฮนเดิล หรือ 1,500 ออบเจ็กต์ GDI/USER)";
    FoTimerSub: "Windows default: 15.6 ms", "Default Windows: 15,6 ms", "ค่าเริ่มต้นของ Windows: 15.6 ms";
    FoDrivers: "Loaded Kernel Drivers", "Driver Kernel Termuat", "ไดรเวอร์เคอร์เนลที่โหลด";
    FoIncidents: "Kernel Incidents (30 days)", "Insiden Kernel (30 hari)", "เหตุการณ์ของเคอร์เนล (30 วัน)";
    FoIncidentsSub: "WHEA {0}, crashes {1}, power loss {2}", "WHEA {0}, crash {1}, mati mendadak {2}", "WHEA {0} แครช {1} ไฟดับ {2}";
    FoEvents: "Recent Kernel Events", "Event Kernel Terbaru", "เหตุการณ์เคอร์เนลล่าสุด";
    FoColTime: "Time", "Waktu", "เวลา";
    FoColDetails: "Details", "Detail", "รายละเอียด";
    FoGpus: "Graphics Adapters", "Adaptor Grafis", "การ์ดจอ";
    FoColVram: "Dedicated VRAM", "VRAM Khusus", "VRAM เฉพาะ";
    FoColVramUsed: "In Use", "Terpakai", "ใช้งานอยู่";
    FoColShared: "Shared RAM In Use", "RAM Bersama Terpakai", "RAM ที่ใช้ร่วมกัน";
    FoTdr: "Driver resets (30 days): {0}", "Reset driver (30 hari): {0}", "ไดรเวอร์รีเซ็ต (30 วัน): {0}";
    FoDisplays: "Displays", "Layar", "จอภาพ";
    FoPrimary: "Primary", "Utama", "จอหลัก";
    FoColResolution: "Resolution", "Resolusi", "ความละเอียด";
    FoColRefresh: "Refresh / Maximum", "Refresh / Maksimum", "รีเฟรช / สูงสุด";
    FoPlan: "Power Plan", "Paket Daya", "แผนการใช้พลังงาน";
    FoOnAc: "On AC power", "Memakai listrik AC", "ใช้ไฟบ้าน";
    FoOnBattery: "On battery", "Memakai baterai", "ใช้แบตเตอรี่";
    FoBatteryCapacity: "{0} of {1} mWh", "{0} dari {1} mWh", "{0} จาก {1} mWh";
    FoBatterySub: "{0} of {1} mWh, {2} cycles", "{0} dari {1} mWh, {2} siklus", "{0} จาก {1} mWh, {2} รอบ";
    FoDraw: "Battery Draw", "Konsumsi Baterai", "การใช้พลังงานแบตเตอรี่";
    FoCharging: "Charging", "Mengisi", "กำลังชาร์จ";
    FoIdleAc: "Not in use", "Tidak dipakai", "ไม่ได้ใช้";
    FoCharge: "Charge: {0}%", "Daya: {0}%", "ระดับแบตเตอรี่: {0}%";
    FoStandby: "Modern Standby (7 days)", "Modern Standby (7 hari)", "Modern Standby (7 วัน)";
    FoStandbyValue: "{0} wakes", "{0} kali bangun", "ตื่น {0} ครั้ง";
    FoStandbySub: "{0} sleep sessions", "{0} sesi tidur", "เข้าสลีป {0} ครั้ง";
    FoNics: "Network Adapters", "Adaptor Jaringan", "อะแดปเตอร์เครือข่าย";
    FoTcp: "Established TCP connections: {0}", "Koneksi TCP aktif: {0}", "การเชื่อมต่อ TCP: {0}";
    FoThroughput: "Throughput: {0}/s", "Throughput: {0}/dtk", "อัตรารับส่ง: {0}/วิ";
    FoColLink: "Link Speed", "Kecepatan Link", "ความเร็วลิงก์";
    FoColErrors: "Errors In / Out", "Error Masuk / Keluar", "ข้อผิดพลาด เข้า / ออก";
    FoColDiscards: "Discards In / Out", "Dibuang Masuk / Keluar", "ถูกทิ้ง เข้า / ออก";
    FoReliability: "Application Crashes and Hangs (14 days)", "Crash dan Hang Aplikasi (14 hari)", "แอปแครชและค้าง (14 วัน)";
    FoColCrashes: "Crashes", "Crash", "แครช";
    FoColHangs: "Hangs", "Hang", "ค้าง";
    FoDiskErrors: "Disk errors (14 days): {0}", "Error disk (14 hari): {0}", "ข้อผิดพลาดของดิสก์ (14 วัน): {0}";
    FoWsl: "WSL2 memory: {0}", "Memori WSL2: {0}", "หน่วยความจำ WSL2: {0}";

    // --- History & Trends ------------------------------------------------------------------
    TrIntro: "Every scan stores a small local summary without names or file paths. Nothing leaves this PC.", "Setiap pemindaian menyimpan ringkasan lokal kecil tanpa nama atau path file. Tidak ada yang keluar dari PC ini.", "การสแกนแต่ละครั้งจะเก็บสรุปขนาดเล็กไว้ในเครื่อง โดยไม่มีชื่อหรือพาธไฟล์ และไม่ส่งข้อมูลออกจากพีซีนี้";
    TrEmpty: "No scans recorded yet. Trends appear after the second scan.", "Belum ada pemindaian tercatat. Tren muncul setelah pemindaian kedua.", "ยังไม่มีบันทึกการสแกน แนวโน้มจะแสดงหลังสแกนครั้งที่สอง";
    TrDisabled: "Recording is turned off in Settings.", "Pencatatan dinonaktifkan di Pengaturan.", "ปิดการบันทึกประวัติไว้ในการตั้งค่า";
    TrScore: "Health Score", "Skor Kesehatan", "คะแนนสุขภาพ";
    TrBoot: "Boot Duration (s)", "Durasi Boot (dtk)", "เวลาเริ่มระบบ (วินาที)";
    TrBattery: "Battery Health (%)", "Kesehatan Baterai (%)", "สุขภาพแบตเตอรี่ (%)";
    TrReclaimable: "Reclaimable Storage (GB)", "Penyimpanan yang Bisa Dibersihkan (GB)", "พื้นที่ที่ล้างได้ (GB)";
    TrNoData: "No data for this measurement.", "Tidak ada data untuk pengukuran ini.", "ไม่มีข้อมูลสำหรับค่านี้";
    TrScans: "Recorded Scans ({0})", "Pemindaian Tercatat ({0})", "การสแกนที่บันทึกไว้ ({0})";
    TrColMode: "Mode", "Mode", "โหมด";
    TrColFindings: "Findings", "Temuan", "ผลที่พบ";
    TrClear: "Delete History", "Hapus Riwayat", "ลบประวัติ";
    TrClearConfirm: "Delete all recorded scans? This cannot be undone.", "Hapus semua pemindaian tercatat? Tindakan ini tidak dapat dibatalkan.", "ลบบันทึกการสแกนทั้งหมดหรือไม่ การลบนี้ย้อนกลับไม่ได้";
    TrFailed: "The scan history could not be updated: {0}", "Riwayat pemindaian tidak dapat diperbarui: {0}", "อัปเดตประวัติการสแกนไม่สำเร็จ: {0}";

    // --- File Search -----------------------------------------------------------------------
    FsIntro: "Finds files and folders by name while you type, on all fixed drives of this PC. File contents are not searched.", "Menemukan file dan folder berdasarkan nama saat Anda mengetik, di semua drive tetap PC ini. Isi file tidak dicari.", "ค้นหาไฟล์และโฟลเดอร์ตามชื่อขณะพิมพ์ ในทุกไดรฟ์ถาวรของพีซีเครื่องนี้ โดยไม่ค้นหาในเนื้อหาไฟล์";
    FsHint: "Type a part of the name, for example: layout, report 2024, *.pdf", "Ketik sebagian nama, misalnya: layout, laporan 2024, *.pdf", "พิมพ์บางส่วนของชื่อ เช่น layout, รายงาน 2024, *.pdf";
    FsHideSystem: "Hide Windows and application files", "Sembunyikan file Windows dan aplikasi", "ซ่อนไฟล์ของ Windows และแอป";
    FsFoldersOnly: "Folders only", "Hanya folder", "เฉพาะโฟลเดอร์";
    FsIndexing: "{0} is being listed ({1} names). You can already search.", "{0} sedang didata ({1} nama). Anda sudah bisa mencari.", "กำลังอ่านรายการของ {0} ({1} ชื่อ) เริ่มค้นหาได้เลย";
    FsReady: "{0} ready, {1} names", "{0} siap, {1} nama", "{0} พร้อมแล้ว {1} ชื่อ";
    FsFound: "{0} found in {1} ms", "{0} ditemukan dalam {1} ms", "พบ {0} รายการ ใน {1} มิลลิวินาที";
    FsLimited: "The best {0} are shown. Type more to narrow the search.", "Menampilkan {0} yang paling cocok. Ketik lebih lengkap untuk mempersempit.", "แสดง {0} รายการที่ตรงที่สุด พิมพ์เพิ่มเพื่อจำกัดผลลัพธ์";
    FsCopyPath: "Copy path", "Salin path", "คัดลอกพาธ";

    // --- Storage Analyzer ------------------------------------------------------------------
    StIntro: "Finds identical files, the largest files and the largest folders. Files you select are moved to the Recycle Bin, never deleted permanently.", "Mencari file yang isinya identik, file terbesar, dan folder terbesar. File yang Anda pilih dipindahkan ke Recycle Bin, tidak pernah dihapus permanen.", "ค้นหาไฟล์ที่เหมือนกัน ไฟล์ที่ใหญ่ที่สุด และโฟลเดอร์ที่ใหญ่ที่สุด ไฟล์ที่คุณเลือกจะถูกย้ายไปถังรีไซเคิล ไม่ลบถาวร";
    StSource: "What to Analyze", "Yang Dianalisis", "สิ่งที่จะวิเคราะห์";
    StChooseFolder: "Choose Folder...", "Pilih Folder...", "เลือกโฟลเดอร์...";
    StMinSize: "List files from:", "Tampilkan file mulai dari:", "แสดงไฟล์ตั้งแต่:";
    StStart: "Analyze", "Mulai Analisis", "เริ่มวิเคราะห์";
    StNoFolder: "Choose a drive or folder first.", "Pilih drive atau folder terlebih dahulu.", "เลือกไดรฟ์หรือโฟลเดอร์ก่อน";
    StNotLocal: "Only folders on a drive of this PC can be analyzed.", "Hanya folder pada drive di PC ini yang dapat dianalisis.", "วิเคราะห์ได้เฉพาะโฟลเดอร์ในไดรฟ์ของพีซีเครื่องนี้";
    StListing: "Listing files: {0} files, {1}", "Mendata file: {0} file, {1}", "กำลังอ่านรายการไฟล์: {0} ไฟล์ {1}";
    StSampling: "Checking possible duplicates: {0} of {1} files", "Memeriksa kandidat duplikat: {0} dari {1} file", "กำลังตรวจไฟล์ที่อาจซ้ำ: {0} จาก {1} ไฟล์";
    StComparing: "Comparing file contents: {0} of {1}", "Membandingkan isi file: {0} dari {1}", "กำลังเปรียบเทียบเนื้อหาไฟล์: {0} จาก {1}";
    StSummary: "{0}: {1} files, {2}. Extra copies use {3}.", "{0}: {1} file, {2}. Salinan berlebih memakai {3}.", "{0}: {1} ไฟล์ {2} สำเนาส่วนเกินใช้พื้นที่ {3}";
    StFinished: "Analyzed {0}. Files below {1} only count toward folder sizes.", "Dianalisis {0}. File di bawah {1} hanya dihitung dalam ukuran folder.", "วิเคราะห์เมื่อ {0} ไฟล์ที่เล็กกว่า {1} นับรวมในขนาดโฟลเดอร์เท่านั้น";
    StUnreadable: "{0} folder(s) could not be read with the current permissions.", "{0} folder tidak dapat dibaca dengan izin saat ini.", "อ่าน {0} โฟลเดอร์ ไม่ได้ด้วยสิทธิ์ปัจจุบัน";
    StCloudOnly: "{0} file(s) exist only in the cloud and were not opened or counted.", "{0} file hanya ada di cloud sehingga tidak dibuka dan tidak dihitung.", "{0} ไฟล์ มีอยู่บนคลาวด์เท่านั้น จึงไม่ได้เปิดหรือนับรวม";
    StTabDuplicates: "Duplicate Files ({0})", "File Duplikat ({0})", "ไฟล์ซ้ำ ({0})";
    StTabFiles: "Largest Files ({0})", "File Terbesar ({0})", "ไฟล์ใหญ่ที่สุด ({0})";
    StTabFolders: "Largest Folders", "Folder Terbesar", "โฟลเดอร์ใหญ่ที่สุด";
    StDuplicatesIntro: "Files of the same type and size whose complete content was compared. At least one copy of each group always stays. Windows and application files are not listed.", "File bertipe dan berukuran sama yang seluruh isinya sudah dibandingkan. Minimal satu salinan di tiap grup selalu dipertahankan. File Windows dan aplikasi tidak ditampilkan.", "ไฟล์ชนิดและขนาดเดียวกันที่เปรียบเทียบเนื้อหาทั้งหมดแล้ว แต่ละกลุ่มจะเหลืออย่างน้อยหนึ่งสำเนาเสมอ ไม่แสดงไฟล์ของ Windows และแอป";
    StDuplicatesNone: "No identical files were found.", "Tidak ditemukan file yang identik.", "ไม่พบไฟล์ที่เหมือนกัน";
    StFilesNone: "No file reaches the minimum size.", "Tidak ada file yang mencapai ukuran minimum.", "ไม่มีไฟล์ที่ถึงขนาดขั้นต่ำ";
    StFoldersIntro: "Click a folder to see what is inside. Folders cannot be deleted here.", "Klik folder untuk melihat isinya. Folder tidak dapat dihapus dari sini.", "คลิกโฟลเดอร์เพื่อดูข้างใน ลบโฟลเดอร์จากหน้านี้ไม่ได้";
    StGroup: "{0} identical files of {1} each, {2} can be freed", "{0} file identik, masing-masing {1}, {2} dapat dibebaskan", "ไฟล์เหมือนกัน {0} ไฟล์ ไฟล์ละ {1} คืนพื้นที่ได้ {2}";
    StDelete: "Delete", "Hapus", "ลบ";
    StName: "Name", "Nama", "ชื่อ";
    StSize: "Size", "Ukuran", "ขนาด";
    StModified: "Modified", "Diubah", "แก้ไขเมื่อ";
    StCreated: "Created", "Dibuat", "สร้างเมื่อ";
    StFolder: "Folder", "Folder", "โฟลเดอร์";
    StFiles: "Files", "File", "ไฟล์";
    StRefresh: "Refresh", "Segarkan", "รีเฟรช";
    StRefreshHint: "Removes files that were deleted or changed elsewhere. This also happens automatically every few seconds. Analyze again to find new files.", "Menghilangkan file yang sudah dihapus atau diubah di luar aplikasi. Ini juga berjalan otomatis setiap beberapa detik. Untuk menemukan file baru, jalankan analisis lagi.", "นำไฟล์ที่ถูกลบหรือแก้ไขจากที่อื่นออกจากรายการ ระบบทำให้อัตโนมัติทุกไม่กี่วินาทีด้วย หากต้องการหาไฟล์ใหม่ โปรดวิเคราะห์อีกครั้ง";
    StRefreshed: "List refreshed, {0} item(s) removed.", "Daftar disegarkan, {0} item dihilangkan dari daftar.", "รีเฟรชรายการแล้ว นำออก {0} รายการ";
    StRefreshNoRoot: "`{0}` is not available, so the list was not refreshed.", "`{0}` tidak tersedia, jadi daftar tidak disegarkan.", "ไม่พบ `{0}` จึงไม่ได้รีเฟรชรายการ";
    StShare: "Share", "Porsi", "สัดส่วน";
    StShow: "Show", "Buka", "เปิด";
    StShowMore: "Show more ({0} hidden)", "Tampilkan lagi ({0} tersembunyi)", "แสดงเพิ่ม (ซ่อนอยู่ {0})";
    StOther: "Files in this folder and small subfolders", "File di folder ini dan subfolder kecil", "ไฟล์ในโฟลเดอร์นี้และโฟลเดอร์ย่อยขนาดเล็ก";
    StProtected: "Protected", "Dilindungi", "ป้องกันไว้";
    StProtectedHint: "Belongs to Windows or an application and cannot be deleted here.", "Milik Windows atau aplikasi sehingga tidak dapat dihapus dari sini.", "เป็นไฟล์ของ Windows หรือแอป จึงลบจากหน้านี้ไม่ได้";
    StLastCopy: "At least one copy must remain.", "Minimal satu salinan harus tersisa.", "ต้องเหลืออย่างน้อยหนึ่งสำเนา";
    StSelected: "{0} file(s) selected, {1}", "{0} file dipilih, {1}", "เลือก {0} ไฟล์ รวม {1}";
    StPreviewDelete: "Preview Deletion", "Pratinjau Penghapusan", "ดูตัวอย่างการลบ";
    StClearSelection: "Clear Selection", "Batalkan Pilihan", "ล้างการเลือก";

    // --- Safe Remediator -------------------------------------------------------------------
    ReIntro: "Every action starts with a dry-run preview and runs only after you confirm it. Reversible changes can be rolled back below.", "Setiap tindakan diawali pratinjau dry-run dan hanya berjalan setelah Anda konfirmasi. Perubahan yang reversibel dapat dibatalkan di bawah.", "ทุกการดำเนินการเริ่มจากตัวอย่างแบบ dry-run และจะทำงานเมื่อคุณยืนยันเท่านั้น การเปลี่ยนแปลงที่ย้อนกลับได้ สามารถย้อนกลับได้ที่ด้านล่าง";
    ReRestorePoint: "Create System Restore Point", "Buat Titik Pemulihan Sistem", "สร้างจุดคืนค่าระบบ";
    ReWorking: "Working...", "Memproses...", "กำลังดำเนินการ...";
    ReCaches: "1. Caches & Temporary Files", "1. Cache & File Sementara", "1. แคชและไฟล์ชั่วคราว";
    ReCachesIntro: "Limited to a fixed list of cache, temp, crash dump and Recycle Bin locations.", "Terbatas pada daftar tetap lokasi cache, temp, crash dump, dan Recycle Bin.", "จำกัดเฉพาะตำแหน่งแคช ไฟล์ชั่วคราว crash dump และถังรีไซเคิลที่กำหนดไว้เท่านั้น";
    ReCachesNone: "No cleanable files were found.", "Tidak ada file yang dapat dibersihkan.", "ไม่พบไฟล์ที่ล้างได้";
    RePreviewClean: "Preview Cleanup", "Pratinjau Pembersihan", "ดูตัวอย่างการล้าง";
    ReStartup: "2. Startup Apps of the Current User", "2. Aplikasi Startup Pengguna Saat Ini", "2. แอปเริ่มต้นของผู้ใช้ปัจจุบัน";
    ReStartupIntro: "Uses the same reversible switch as Task Manager. Entries are never deleted.", "Memakai sakelar reversibel yang sama dengan Task Manager. Entri tidak pernah dihapus.", "ใช้สวิตช์แบบเดียวกับ Task Manager ซึ่งย้อนกลับได้ และไม่ลบรายการใด ๆ";
    RePreviewDisable: "Preview Disable", "Pratinjau Nonaktifkan", "ดูตัวอย่างการปิด";
    RePreviewEnable: "Preview Enable", "Pratinjau Aktifkan", "ดูตัวอย่างการเปิด";
    ReWsl: "3. WSL2 Memory Limit (.wslconfig)", "3. Batas Memori WSL2 (.wslconfig)", "3. ขีดจำกัดหน่วยความจำ WSL2 (.wslconfig)";
    ReWslIntro: "By default WSL2 may hold half of the RAM. All other lines of the file are preserved.", "Secara default WSL2 dapat menahan separuh RAM. Semua baris lain dalam file dipertahankan.", "ค่าเริ่มต้น WSL2 อาจใช้ RAM ถึงครึ่งหนึ่ง บรรทัดอื่นในไฟล์จะคงเดิมทั้งหมด";
    ReWslLimit: "Memory limit:", "Batas memori:", "ขีดจำกัด:";
    ReWslPreview: "Preview .wslconfig", "Pratinjau .wslconfig", "ดูตัวอย่าง .wslconfig";
    ReJournal: "Undo Journal ({0})", "Jurnal Undo ({0})", "บันทึกการย้อนกลับ ({0})";
    ReJournalNone: "No changes have been made yet.", "Belum ada perubahan yang dilakukan.", "ยังไม่มีการเปลี่ยนแปลง";
    ReRollback: "Roll Back", "Batalkan", "ย้อนกลับ";
    ReRolledBack: "Rolled back", "Sudah dibatalkan", "ย้อนกลับแล้ว";
    ReReversible: "Reversible", "Reversibel", "ย้อนกลับได้";
    ReIrreversible: "Not reversible", "Tidak reversibel", "ย้อนกลับไม่ได้";
    RePreviewBadge: "DRY-RUN PREVIEW", "PRATINJAU DRY-RUN", "ตัวอย่าง DRY-RUN";
    ReSafe: "Safe", "Aman", "ปลอดภัย";
    ReConfirm: "Confirm & Apply", "Konfirmasi & Terapkan", "ยืนยันและดำเนินการ";
    ReRescan: "Run a scan to refresh the report.", "Jalankan pemindaian untuk memperbarui laporan.", "สแกนใหม่เพื่ออัปเดตรายงาน";
    ReFilesShown: "First {0} of {1} files:", "{0} dari {1} file pertama:", "{0} ไฟล์แรกจาก {1}:";

    // --- Compare & Export ------------------------------------------------------------------
    CxExport: "Export Report", "Ekspor Laporan", "ส่งออกรายงาน";
    CxExportIntro: "JSON is for comparisons and always language-neutral. Markdown and HTML use the selected language.", "JSON dipakai untuk perbandingan dan selalu netral bahasa. Markdown dan HTML memakai bahasa yang dipilih.", "JSON ใช้สำหรับเปรียบเทียบ และไม่ขึ้นกับภาษา ส่วน Markdown และ HTML ใช้ภาษาที่เลือก";
    CxAnonymize: "Remove user name, computer name and account IDs", "Hapus nama pengguna, nama komputer, dan ID akun", "ลบชื่อผู้ใช้ ชื่อคอมพิวเตอร์ และรหัสบัญชี";
    CxSaved: "Saved to {0}", "Disimpan ke {0}", "บันทึกไปที่ {0}";
    CxSaveFailed: "Export failed: {0}", "Ekspor gagal: {0}", "ส่งออกไม่สำเร็จ: {0}";
    CxCompare: "Before / After Comparison", "Perbandingan Sebelum / Sesudah", "เปรียบเทียบก่อน / หลัง";
    CxCompareIntro: "Load two exported JSON reports to verify whether a change really helped.", "Muat dua laporan JSON untuk memastikan apakah suatu perubahan benar-benar membantu.", "เปิดรายงาน JSON สองไฟล์ เพื่อยืนยันว่าการเปลี่ยนแปลงช่วยได้จริงหรือไม่";
    CxLoadBefore: "Load Before (.json)", "Muat Sebelum (.json)", "เปิดไฟล์ก่อน (.json)";
    CxLoadAfter: "Load After (.json)", "Muat Sesudah (.json)", "เปิดไฟล์หลัง (.json)";
    CxUseCurrent: "Use Current Scan as After", "Pakai Pindaian Saat Ini sebagai Sesudah", "ใช้ผลสแกนปัจจุบันเป็นหลัง";
    CxCurrent: "Current scan", "Pindaian saat ini", "ผลสแกนปัจจุบัน";
    CxBefore: "Before", "Sebelum", "ก่อน";
    CxAfter: "After", "Sesudah", "หลัง";
    CxNotLoaded: "not loaded", "belum dimuat", "ยังไม่ได้เปิด";
    CxInvalid: "This is not a readable WinVerdict report: {0}", "Bukan laporan WinVerdict yang dapat dibaca: {0}", "ไฟล์นี้ไม่ใช่รายงาน WinVerdict ที่อ่านได้: {0}";
    CxScoreChange: "Health Score:", "Skor Kesehatan:", "คะแนนสุขภาพ:";
    CxMetric: "Measurement", "Pengukuran", "ค่าที่วัด";
    CxDelta: "Change", "Perubahan", "ผลต่าง";
    CxResolved: "Resolved ({0})", "Teratasi ({0})", "แก้ไขแล้ว ({0})";
    CxNew: "New ({0})", "Baru ({0})", "พบใหม่ ({0})";
    CxPersisting: "Still Present ({0})", "Masih Ada ({0})", "ยังพบอยู่ ({0})";
}
