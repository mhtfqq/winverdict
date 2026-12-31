use super::Locale;

/// Declares every verdict a rule can emit, with title, summary and recommendation in all locales.
macro_rules! finding_catalog {
    ($(
        $variant:ident = $key:literal ($rule:literal) {
            title: [$t_en:literal, $t_id:literal, $t_th:literal $(,)?],
            summary: [$s_en:literal, $s_id:literal, $s_th:literal $(,)?],
            recommendation: [$r_en:literal, $r_id:literal, $r_th:literal $(,)?] $(,)?
        }
    )+) => {
        /// Stable, language-invariant identifier of one kind of verdict.
        ///
        /// A rule that can report several distinct problems has one key per problem, written as
        /// `RULE-ID/variant`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum FindingKey { $($variant),+ }

        impl FindingKey {
            pub const ALL: &'static [FindingKey] = &[$(FindingKey::$variant),+];

            pub const fn as_str(self) -> &'static str {
                match self { $(FindingKey::$variant => $key),+ }
            }

            pub const fn rule_id(self) -> &'static str {
                match self { $(FindingKey::$variant => $rule),+ }
            }

            pub fn from_key(key: &str) -> Option<Self> {
                match key { $($key => Some(FindingKey::$variant),)+ _ => None }
            }

            pub const fn title(self, locale: Locale) -> &'static str {
                match self { $(FindingKey::$variant => match locale {
                    Locale::En => $t_en, Locale::Id => $t_id, Locale::Th => $t_th,
                }),+ }
            }

            pub const fn summary(self, locale: Locale) -> &'static str {
                match self { $(FindingKey::$variant => match locale {
                    Locale::En => $s_en, Locale::Id => $s_id, Locale::Th => $s_th,
                }),+ }
            }

            pub const fn recommendation(self, locale: Locale) -> &'static str {
                match self { $(FindingKey::$variant => match locale {
                    Locale::En => $r_en, Locale::Id => $r_id, Locale::Th => $r_th,
                }),+ }
            }
        }
    };
}

finding_catalog! {
    SlowBoot = "BOOT-001" ("BOOT-001") {
        title: [
            "Slow Windows Boot Detected ({0})",
            "Boot Windows Lambat Terdeteksi ({0})",
            "ตรวจพบ Windows เริ่มระบบช้า ({0})",
        ],
        summary: [
            "Windows recorded a prolonged startup duration in the Diagnostics-Performance Event Log. Extended boot times are typically caused by heavy startup applications, auto-start services, or slow storage initialization.",
            "Windows mencatat durasi startup yang panjang di Event Log Diagnostics-Performance. Boot yang lama biasanya disebabkan aplikasi startup yang berat, layanan yang berjalan otomatis, atau inisialisasi penyimpanan yang lambat.",
            "Windows บันทึกเวลาเริ่มระบบที่นานผิดปกติไว้ใน Event Log ของ Diagnostics-Performance สาเหตุที่พบบ่อยคือ แอปเริ่มต้นที่ใช้ทรัพยากรมาก บริการที่เริ่มอัตโนมัติ หรือที่เก็บข้อมูลเริ่มทำงานช้า",
        ],
        recommendation: [
            "Review high-impact startup apps in Windows Settings > Apps > Startup and inspect System Forensics > Boot & Persistence for specific Event ID 101 culprits.",
            "Tinjau aplikasi startup berdampak tinggi di Pengaturan Windows > Aplikasi > Startup, lalu periksa Forensik Sistem > Boot & Persistensi untuk melihat penyebab spesifik dari Event ID 101.",
            "ตรวจสอบแอปเริ่มต้นที่มีผลกระทบสูงใน การตั้งค่า Windows > แอป > การเริ่มต้น และดูหน้า ข้อมูลเชิงลึกของระบบ > การเริ่มระบบ เพื่อหาต้นเหตุจาก Event ID 101",
        ],
    }
    BootCulprits = "BOOT-002" ("BOOT-002") {
        title: [
            "{0} Application(s) Measurably Delayed Windows Boot",
            "{0} Aplikasi Terukur Memperlambat Boot Windows",
            "มี {0} แอปที่ทำให้ Windows เริ่มระบบช้าลงอย่างวัดได้",
        ],
        summary: [
            "Windows Diagnostics-Performance (Event ID 101) logged concrete startup delays up to +{1} caused by individual applications launching at boot during the last 30 days.",
            "Windows Diagnostics-Performance (Event ID 101) mencatat keterlambatan startup nyata hingga +{1} akibat aplikasi tertentu yang berjalan saat boot dalam 30 hari terakhir.",
            "Windows Diagnostics-Performance (Event ID 101) บันทึกความล่าช้าสูงสุด +{1} จากแอปที่เปิดขณะเริ่มระบบ ในช่วง 30 วันที่ผ่านมา",
        ],
        recommendation: [
            "Disable non-essential applications listed above from launching automatically at sign-in, or switch them to manual launch.",
            "Nonaktifkan aplikasi tidak penting di atas agar tidak berjalan otomatis saat masuk, atau ubah menjadi dijalankan manual.",
            "ปิดการเปิดอัตโนมัติของแอปที่ไม่จำเป็นในรายการด้านบน หรือเปลี่ยนเป็นเปิดด้วยตนเอง",
        ],
    }
    StartupFootprint = "BOOT-003" ("BOOT-003") {
        title: [
            "High Startup & Auto-Start Service Footprint",
            "Beban Aplikasi Startup & Layanan Otomatis Tinggi",
            "แอปเริ่มต้นและบริการอัตโนมัติมีจำนวนมาก",
        ],
        summary: [
            "A large number of applications and third-party services start automatically with Windows, increasing post-login CPU/disk contention and baseline RAM consumption.",
            "Banyak aplikasi dan layanan pihak ketiga berjalan otomatis bersama Windows, sehingga menambah perebutan CPU/disk setelah masuk dan pemakaian RAM dasar.",
            "มีแอปและบริการของบุคคลที่สามจำนวนมากเริ่มทำงานพร้อม Windows ทำให้แย่งใช้ CPU และดิสก์หลังเข้าสู่ระบบ และใช้ RAM พื้นฐานเพิ่มขึ้น",
        ],
        recommendation: [
            "Review System Forensics > Boot & Persistence and disable apps you do not need immediately after signing in. Avoid disabling unfamiliar security or hardware driver services.",
            "Periksa Forensik Sistem > Boot & Persistensi, lalu nonaktifkan aplikasi yang tidak langsung Anda butuhkan setelah masuk. Jangan nonaktifkan layanan keamanan atau driver perangkat keras yang tidak Anda kenal.",
            "ตรวจสอบหน้า ข้อมูลเชิงลึกของระบบ > การเริ่มระบบ แล้วปิดแอปที่ไม่ต้องใช้ทันทีหลังเข้าสู่ระบบ หลีกเลี่ยงการปิดบริการด้านความปลอดภัยหรือไดรเวอร์ที่ไม่รู้จัก",
        ],
    }
    FrequentTasks = "BOOT-004" ("BOOT-004") {
        title: [
            "{0} High-Frequency Background Scheduled Task(s) Detected",
            "{0} Tugas Terjadwal Latar Belakang Berfrekuensi Tinggi Terdeteksi",
            "พบงานตามกำหนดเวลาเบื้องหลังที่ทำงานถี่ {0} รายการ",
        ],
        summary: [
            "Enabled third-party scheduled tasks repeating every 15 minutes or less wake CPU cores periodically and can trigger background updater or telemetry bursts.",
            "Tugas terjadwal pihak ketiga yang aktif dan berulang setiap 15 menit atau kurang membangunkan core CPU secara berkala dan dapat memicu lonjakan aktivitas updater atau telemetri.",
            "งานตามกำหนดเวลาของบุคคลที่สามที่ทำซ้ำทุก 15 นาทีหรือถี่กว่า จะปลุกคอร์ CPU เป็นระยะ และอาจทำให้ตัวอัปเดตหรือการส่งข้อมูลเบื้องหลังทำงานเป็นช่วง ๆ",
        ],
        recommendation: [
            "Inspect these tasks in Windows Task Scheduler (taskschd.msc) and disable or lengthen intervals for non-essential third-party updaters.",
            "Periksa tugas ini di Penjadwal Tugas Windows (taskschd.msc), lalu nonaktifkan atau perpanjang interval updater pihak ketiga yang tidak penting.",
            "ตรวจสอบงานเหล่านี้ใน Task Scheduler (taskschd.msc) แล้วปิดหรือเพิ่มระยะเวลาทำซ้ำของตัวอัปเดตที่ไม่จำเป็น",
        ],
    }
    ShellFootprint = "SHELL-001/footprint" ("SHELL-001") {
        title: [
            "{0} Third-Party Context Menu Extensions Load Into Explorer",
            "{0} Ekstensi Menu Konteks Pihak Ketiga Dimuat ke Explorer",
            "มีส่วนขยายเมนูบริบทของบุคคลที่สาม {0} รายการโหลดเข้า Explorer",
        ],
        summary: [
            "Every registered context menu handler is an in-process DLL that explorer.exe loads and queries before a right-click menu can be drawn. A large number of third-party handlers is a common cause of slow context menus and Explorer hangs.",
            "Setiap handler menu konteks yang terdaftar adalah DLL yang dimuat dan ditanyai explorer.exe sebelum menu klik kanan bisa digambar. Handler pihak ketiga yang banyak sering menjadi penyebab menu konteks lambat dan Explorer macet.",
            "ตัวจัดการเมนูบริบทแต่ละตัวคือ DLL ที่ explorer.exe ต้องโหลดและเรียกถามก่อนวาดเมนูคลิกขวา หากมีของบุคคลที่สามจำนวนมาก มักทำให้เมนูเปิดช้าและ Explorer ค้าง",
        ],
        recommendation: [
            "Review System Forensics > Shell Extensions, then turn off Explorer integration in the settings of applications whose menu entries you never use, or uninstall those applications.",
            "Tinjau Forensik Sistem > Ekstensi Shell, lalu matikan integrasi Explorer di pengaturan aplikasi yang entri menunya tidak pernah Anda pakai, atau copot aplikasi tersebut.",
            "ดูหน้า ข้อมูลเชิงลึกของระบบ > ส่วนขยาย Explorer แล้วปิดการผสานกับ Explorer ในการตั้งค่าของแอปที่ไม่เคยใช้เมนู หรือถอนการติดตั้งแอปนั้น",
        ],
    }
    ShellOverlaySlots = "SHELL-001/overlay_slots" ("SHELL-001") {
        title: [
            "{0} Icon Overlay Handlers Compete for 15 Windows Slots",
            "{0} Handler Overlay Ikon Berebut 15 Slot Windows",
            "ตัวจัดการไอคอนซ้อน {0} รายการแย่งใช้ 15 ช่องของ Windows",
        ],
        summary: [
            "Windows Explorer only honors the first 15 registered icon overlay handlers in alphabetical order. The remaining handlers are ignored, so sync or version-control status icons silently disappear.",
            "Windows Explorer hanya memakai 15 handler overlay ikon pertama menurut urutan abjad. Sisanya diabaikan, sehingga ikon status sinkronisasi atau version control hilang tanpa pemberitahuan.",
            "Windows Explorer ใช้เพียง 15 ตัวจัดการไอคอนซ้อนแรกตามลำดับตัวอักษร ส่วนที่เหลือถูกละเว้น ทำให้ไอคอนสถานะการซิงค์หรือระบบควบคุมเวอร์ชันหายไปโดยไม่แจ้งเตือน",
        ],
        recommendation: [
            "Disable icon overlays in the settings of cloud-sync or version-control clients you no longer use, or uninstall those clients.",
            "Matikan overlay ikon di pengaturan klien cloud-sync atau version control yang tidak lagi dipakai, atau copot klien tersebut.",
            "ปิดไอคอนซ้อนในการตั้งค่าของโปรแกรมซิงค์คลาวด์หรือระบบควบคุมเวอร์ชันที่ไม่ได้ใช้แล้ว หรือถอนการติดตั้ง",
        ],
    }
    ShellOrphaned = "SHELL-001/orphaned" ("SHELL-001") {
        title: [
            "{0} Shell Extension Registration(s) Point to a Missing DLL",
            "{0} Registrasi Ekstensi Shell Mengarah ke DLL yang Hilang",
            "การลงทะเบียนส่วนขยายเชลล์ {0} รายการชี้ไปยัง DLL ที่ไม่มีอยู่",
        ],
        summary: [
            "Explorer still tries to load these handlers although their DLL no longer exists, usually because an application was removed incompletely. This is reported for transparency and deducts 0 health points.",
            "Explorer tetap mencoba memuat handler ini walaupun DLL-nya sudah tidak ada, biasanya karena aplikasi tidak terhapus bersih. Temuan ini dilaporkan demi transparansi dan tidak mengurangi skor.",
            "Explorer ยังพยายามโหลดตัวจัดการเหล่านี้แม้ไม่มีไฟล์ DLL แล้ว มักเกิดจากการถอนการติดตั้งแอปไม่สมบูรณ์ รายการนี้แจ้งเพื่อความโปร่งใส และไม่หักคะแนน",
        ],
        recommendation: [
            "Reinstall the listed application and uninstall it again with its own uninstaller so that it removes its registration cleanly.",
            "Pasang ulang aplikasi tersebut, lalu copot lagi dengan uninstaller bawaannya agar registrasinya terhapus dengan bersih.",
            "ติดตั้งแอปในรายการใหม่ แล้วถอนการติดตั้งด้วยตัวถอนของแอปเอง เพื่อให้ลบการลงทะเบียนออกอย่างสมบูรณ์",
        ],
    }
    CpuThrottling = "CPU-001" ("CPU-001") {
        title: [
            "CPU Frequency Throttling or Power Cap Active",
            "Throttling Frekuensi CPU atau Batas Daya Aktif",
            "CPU ถูกลดความถี่หรือจำกัดพลังงานอยู่",
        ],
        summary: [
            "Windows Power Management reports that processor frequency is significantly capped below rated maximum clock speed, which directly reduces single-threaded responsiveness and build/render throughput.",
            "Manajemen Daya Windows melaporkan bahwa frekuensi prosesor dibatasi jauh di bawah clock maksimumnya, sehingga langsung menurunkan responsivitas single-thread serta kecepatan build dan render.",
            "ระบบจัดการพลังงานของ Windows รายงานว่าความถี่ CPU ถูกจำกัดต่ำกว่าความเร็วสูงสุดมาก ทำให้การตอบสนองแบบเธรดเดียว และความเร็วในการบิลด์หรือเรนเดอร์ลดลงโดยตรง",
        ],
        recommendation: [
            "Check Windows Power Mode (Balanced / Best Performance on AC power), inspect Advanced Power Plan 'Maximum processor state' (ensure 100% on AC), and verify cooling/airflow if running on a laptop.",
            "Periksa Mode Daya Windows (Seimbang / Performa Terbaik saat memakai adaptor), pastikan 'Maximum processor state' di paket daya lanjutan bernilai 100% saat memakai adaptor, dan cek pendinginan atau aliran udara jika memakai laptop.",
            "ตรวจสอบโหมดพลังงานของ Windows (สมดุล / ประสิทธิภาพสูงสุดเมื่อเสียบปลั๊ก) ตรวจว่า 'Maximum processor state' เป็น 100% เมื่อเสียบปลั๊ก และตรวจการระบายความร้อนหากใช้แล็ปท็อป",
        ],
    }
    CpuQueue = "CPU-002" ("CPU-002") {
        title: [
            "High CPU Scheduler Queue Contention",
            "Antrean Penjadwal CPU Padat",
            "คิวตัวจัดตารางงาน CPU หนาแน่น",
        ],
        summary: [
            "More runnable threads are queued than your physical CPU cores can dispatch promptly, causing visible UI hitching and delayed application responses.",
            "Jumlah thread yang siap berjalan melebihi kemampuan core CPU fisik untuk melayaninya dengan segera, sehingga antarmuka tersendat dan aplikasi lambat merespons.",
            "มีเธรดที่พร้อมทำงานรออยู่มากกว่าที่คอร์ CPU จะจัดการได้ทัน ทำให้หน้าจอกระตุกและแอปตอบสนองช้า",
        ],
        recommendation: [
            "Check the Live Process Profiler to identify which processes are saturating CPU cores and close or throttle unnecessary background workloads.",
            "Periksa profil proses langsung untuk melihat proses yang membebani core CPU, lalu tutup atau batasi beban latar belakang yang tidak perlu.",
            "ดูโปรไฟล์โปรเซสแบบสดเพื่อหาว่าโปรเซสใดใช้คอร์ CPU จนเต็ม แล้วปิดหรือลดงานเบื้องหลังที่ไม่จำเป็น",
        ],
    }
    VbsActive = "CPU-003" ("CPU-003") {
        title: [
            "Virtualization-Based Security (VBS / Memory Integrity) Is Active",
            "Keamanan Berbasis Virtualisasi (VBS / Integritas Memori) Aktif",
            "ความปลอดภัยที่ใช้การจำลองเสมือน (VBS / ความสมบูรณ์ของหน่วยความจำ) เปิดอยู่",
        ],
        summary: [
            "VBS and Memory Integrity (HVCI) provide strong hardware-backed kernel protection on Windows 11, at a modest CPU/memory virtualization overhead (~3-8% in select CPU-bound workloads and games). This is reported for transparency and deducts 0 health points.",
            "VBS dan Integritas Memori (HVCI) memberi perlindungan kernel yang kuat berbasis perangkat keras di Windows 11, dengan overhead virtualisasi CPU/memori yang kecil (~3-8% pada beban kerja CPU dan game tertentu). Ini dilaporkan demi transparansi dan tidak mengurangi skor.",
            "VBS และความสมบูรณ์ของหน่วยความจำ (HVCI) ช่วยปกป้องเคอร์เนลด้วยฮาร์ดแวร์บน Windows 11 โดยมีภาระเพิ่มเล็กน้อย (ประมาณ 3-8% ในงานหนัก CPU และเกมบางประเภท) รายการนี้แจ้งเพื่อความโปร่งใส และไม่หักคะแนน",
        ],
        recommendation: [
            "Keep Memory Integrity enabled for everyday security. Only consider evaluating its trade-off on dedicated offline gaming rigs via Windows Security > Device Security > Core Isolation.",
            "Biarkan Integritas Memori aktif untuk keamanan sehari-hari. Pertimbangkan untung-ruginya hanya pada PC gaming khusus yang offline, lewat Keamanan Windows > Keamanan Perangkat > Isolasi Core.",
            "ควรเปิดความสมบูรณ์ของหน่วยความจำไว้เพื่อความปลอดภัยในการใช้งานทั่วไป พิจารณาข้อแลกเปลี่ยนเฉพาะเครื่องเล่นเกมที่ไม่ต่ออินเทอร์เน็ต ผ่าน Windows Security > Device Security > Core Isolation",
        ],
    }
    MemoryThrashing = "MEM-001" ("MEM-001") {
        title: [
            "Active Memory Thrashing (High Hard Page Faults)",
            "Memory Thrashing Aktif (Hard Page Fault Tinggi)",
            "หน่วยความจำกำลังสลับหน้าอย่างหนัก (Hard Page Fault สูง)",
        ],
        summary: [
            "Windows is actively reading paged-out memory back from disk due to physical RAM exhaustion. Unlike harmless Standby RAM caching, sustained hard page faults directly stall foreground responsiveness.",
            "Windows terus membaca kembali memori dari disk karena RAM fisik habis. Berbeda dengan cache Standby yang tidak berbahaya, hard page fault yang terus-menerus langsung menghambat aplikasi yang sedang dipakai.",
            "Windows กำลังอ่านหน่วยความจำกลับมาจากดิสก์เพราะ RAM ไม่พอ ต่างจากแคช Standby ที่ไม่เป็นอันตราย เพราะ Hard Page Fault ต่อเนื่องทำให้แอปที่ใช้อยู่หยุดชะงักโดยตรง",
        ],
        recommendation: [
            "Close top private-memory consumers identified in the Live Process Profiler (such as idle browser tabs, Electron apps, or uncapped VMs/WSL2), or consider upgrading physical RAM.",
            "Tutup proses dengan memori privat terbesar di profil proses langsung (misalnya tab browser menganggur, aplikasi Electron, atau VM/WSL2 tanpa batas), atau pertimbangkan menambah RAM.",
            "ปิดโปรเซสที่ใช้หน่วยความจำส่วนตัวมากที่สุดในโปรไฟล์โปรเซสแบบสด (เช่น แท็บเบราว์เซอร์ที่ไม่ใช้ แอป Electron หรือ VM/WSL2 ที่ไม่จำกัด) หรือพิจารณาเพิ่ม RAM",
        ],
    }
    CommitPressure = "MEM-002" ("MEM-002") {
        title: [
            "High Virtual Memory Commit Pressure ({0})",
            "Tekanan Commit Memori Virtual Tinggi ({0})",
            "การจองหน่วยความจำเสมือนสูง ({0})",
        ],
        summary: [
            "Total committed virtual memory is approaching the system commit limit (physical RAM + pagefile). Reaching 100% causes allocation failures, application crashes, and GPU driver errors.",
            "Total memori virtual yang di-commit mendekati batas commit sistem (RAM fisik + pagefile). Bila mencapai 100%, alokasi memori gagal, aplikasi crash, dan driver GPU error.",
            "หน่วยความจำเสมือนที่จองไว้ใกล้ถึงขีดจำกัดของระบบ (RAM + pagefile) หากถึง 100% จะจองหน่วยความจำไม่ได้ แอปขัดข้อง และไดรเวอร์ GPU เกิดข้อผิดพลาด",
        ],
        recommendation: [
            "Reduce heavy virtual-memory workloads and verify that Windows automatic pagefile management is enabled (never disable the pagefile on Windows 11).",
            "Kurangi beban kerja yang banyak memakai memori virtual dan pastikan pengelolaan pagefile otomatis Windows aktif (jangan pernah mematikan pagefile di Windows 11).",
            "ลดงานที่ใช้หน่วยความจำเสมือนมาก และตรวจว่า Windows จัดการ pagefile อัตโนมัติอยู่ (อย่าปิด pagefile บน Windows 11)",
        ],
    }
    NonPagedPool = "MEM-003" ("MEM-003") {
        title: [
            "Elevated Kernel Non-Paged Pool ({0})",
            "Non-Paged Pool Kernel Tinggi ({0})",
            "Non-Paged Pool ของเคอร์เนลสูง ({0})",
        ],
        summary: [
            "Non-paged kernel memory cannot be paged to disk. An unusually large non-paged pool is a classic signature of a leaking network, RGB/peripheral, antivirus, or virtualization kernel driver.",
            "Memori kernel non-paged tidak bisa dipindahkan ke disk. Non-paged pool yang luar biasa besar adalah ciri khas kebocoran driver kernel jaringan, RGB/periferal, antivirus, atau virtualisasi.",
            "หน่วยความจำเคอร์เนลแบบ non-paged ย้ายไปเก็บบนดิสก์ไม่ได้ หากมีขนาดใหญ่ผิดปกติ มักเป็นสัญญาณว่าไดรเวอร์เครือข่าย RGB/อุปกรณ์ต่อพ่วง แอนติไวรัส หรือการจำลองเสมือน มีหน่วยความจำรั่ว",
        ],
        recommendation: [
            "Update NIC, Wi-Fi, chipset, and peripheral/RGB drivers. If the pool climbs steadily over days of uptime, inspect driver pool tags using Microsoft's PoolMon (WDK) after rebooting.",
            "Perbarui driver NIC, Wi-Fi, chipset, dan periferal/RGB. Bila pool terus naik selama berhari-hari, reboot lalu periksa pool tag driver dengan PoolMon dari Microsoft (WDK).",
            "อัปเดตไดรเวอร์ NIC, Wi-Fi, ชิปเซ็ต และอุปกรณ์ต่อพ่วง/RGB หาก pool เพิ่มขึ้นเรื่อย ๆ หลายวัน ให้รีบูตแล้วตรวจ pool tag ด้วย PoolMon ของ Microsoft (WDK)",
        ],
    }
    HandleLeak = "MEM-004" ("MEM-004") {
        title: [
            "Possible Handle or GDI/USER Object Leak in {0} Process(es)",
            "Kemungkinan Kebocoran Handle atau Objek GDI/USER di {0} Proses",
            "อาจมีการรั่วของ Handle หรือออบเจ็กต์ GDI/USER ใน {0} โปรเซส",
        ],
        summary: [
            "Processes holding excessive kernel handles or GDI/USER objects consume desktop heap and degrade Desktop Window Manager (dwm.exe) responsiveness over long sessions.",
            "Proses yang menahan terlalu banyak handle kernel atau objek GDI/USER menghabiskan desktop heap dan menurunkan responsivitas Desktop Window Manager (dwm.exe) pada sesi panjang.",
            "โปรเซสที่ถือ handle ของเคอร์เนลหรือออบเจ็กต์ GDI/USER มากเกินไป จะกินพื้นที่ desktop heap และทำให้ Desktop Window Manager (dwm.exe) ตอบสนองช้าลงเมื่อใช้งานนาน",
        ],
        recommendation: [
            "Restart the flagged application(s) and check for updates; if the handle or GDI count grows continuously after restart, report the leak to the application vendor.",
            "Mulai ulang aplikasi yang ditandai dan periksa pembaruannya. Bila jumlah handle atau GDI terus naik setelahnya, laporkan kebocoran itu ke pembuat aplikasi.",
            "เริ่มแอปที่ถูกระบุใหม่และตรวจหาอัปเดต หากจำนวน handle หรือ GDI ยังเพิ่มต่อเนื่อง ให้แจ้งผู้พัฒนาแอป",
        ],
    }
    SingleChannelRam = "MEM-005/single_channel" ("MEM-005") {
        title: [
            "Single-Channel RAM Configuration Detected (SMBIOS Type 17)",
            "Konfigurasi RAM Single-Channel Terdeteksi (SMBIOS Type 17)",
            "พบการติดตั้ง RAM แบบ Single-Channel (SMBIOS Type 17)",
        ],
        summary: [
            "Only one memory module is populated across multiple available DIMM slots. Single-channel memory halves theoretical memory bandwidth, impacting integrated GPU performance and memory-bound workloads.",
            "Hanya satu modul memori yang terpasang dari beberapa slot DIMM yang tersedia. Memori single-channel memangkas separuh bandwidth teoretis, sehingga memengaruhi GPU terintegrasi dan beban kerja yang bergantung pada memori.",
            "มีโมดูลหน่วยความจำเพียงแถวเดียวจากหลายสล็อต DIMM แบบ single-channel ลดแบนด์วิดท์ตามทฤษฎีลงครึ่งหนึ่ง กระทบ GPU ในตัวและงานที่ใช้หน่วยความจำมาก",
        ],
        recommendation: [
            "If your system supports upgradeable RAM, installing a matched second DIMM unlocks dual-channel bandwidth.",
            "Jika RAM sistem Anda bisa ditambah, memasang DIMM kedua yang sepadan akan mengaktifkan bandwidth dual-channel.",
            "หากเครื่องรองรับการเพิ่ม RAM การติดตั้ง DIMM แถวที่สองที่เข้าคู่กันจะเปิดใช้แบนด์วิดท์แบบ dual-channel",
        ],
    }
    RamBelowRated = "MEM-005/below_rated_speed" ("MEM-005") {
        title: [
            "Memory Running Below Rated Transfer Speed",
            "Memori Berjalan di Bawah Kecepatan Transfer Resmi",
            "หน่วยความจำทำงานต่ำกว่าความเร็วที่กำหนด",
        ],
        summary: [
            "SMBIOS Type 17 reports memory modules operating below their rated speed, which commonly occurs when BIOS XMP/EXPO profiles are inactive or memory falls back to JEDEC base clocks.",
            "SMBIOS Type 17 melaporkan modul memori berjalan di bawah kecepatan resminya. Ini umum terjadi bila profil XMP/EXPO di BIOS tidak aktif atau memori kembali ke clock dasar JEDEC.",
            "SMBIOS Type 17 รายงานว่าโมดูลหน่วยความจำทำงานต่ำกว่าความเร็วที่กำหนด มักเกิดเมื่อไม่ได้เปิดโปรไฟล์ XMP/EXPO ใน BIOS หรือหน่วยความจำกลับไปใช้ความเร็วพื้นฐาน JEDEC",
        ],
        recommendation: [
            "On desktop motherboards that support XMP/DOCP/EXPO, verify your BIOS memory profile if you want full rated memory speed.",
            "Pada motherboard desktop yang mendukung XMP/DOCP/EXPO, periksa profil memori di BIOS bila Anda ingin kecepatan penuh.",
            "สำหรับเมนบอร์ดเดสก์ท็อปที่รองรับ XMP/DOCP/EXPO ให้ตรวจโปรไฟล์หน่วยความจำใน BIOS หากต้องการความเร็วเต็ม",
        ],
    }
    CpuHog = "PROC-001" ("PROC-001") {
        title: [
            "{0} Process(es) Consuming High CPU During Audit",
            "{0} Proses Memakai CPU Tinggi Selama Audit",
            "มี {0} โปรเซสใช้ CPU สูงระหว่างการตรวจ",
        ],
        summary: [
            "Live Win32 process sampling ({1} ms window) captured sustained CPU load peaking at {2}% from {3}.",
            "Pengambilan sampel proses Win32 secara langsung (jendela {1} ms) menangkap beban CPU berkelanjutan dengan puncak {2}% dari {3}.",
            "การสุ่มตัวอย่างโปรเซส Win32 แบบสด (ช่วง {1} มิลลิวินาที) พบภาระ CPU ต่อเนื่องสูงสุด {2}% จาก {3}",
        ],
        recommendation: [
            "Verify whether these processes reflect intentional work (such as builds or video encoding). If unexpected, investigate runaway background tabs, indexers, or updaters.",
            "Pastikan apakah proses ini memang pekerjaan yang disengaja (seperti build atau encoding video). Bila tidak, periksa tab latar belakang, pengindeks, atau updater yang tidak terkendali.",
            "ตรวจว่าโปรเซสเหล่านี้เป็นงานที่ตั้งใจทำหรือไม่ (เช่น บิลด์หรือเข้ารหัสวิดีโอ) หากไม่ใช่ ให้ตรวจแท็บเบื้องหลัง ตัวทำดัชนี หรือตัวอัปเดตที่ทำงานผิดปกติ",
        ],
    }
    IoHog = "PROC-002" ("PROC-002") {
        title: [
            "Heavy Background Disk I/O From {0} Process(es)",
            "I/O Disk Latar Belakang Berat dari {0} Proses",
            "มี {0} โปรเซสอ่านเขียนดิสก์เบื้องหลังอย่างหนัก",
        ],
        summary: [
            "Sustained multi-megabyte disk reads or writes during normal usage increase storage queue depth and cause stutter in interactive applications.",
            "Pembacaan atau penulisan disk berukuran besar secara terus-menerus saat pemakaian normal menambah antrean penyimpanan dan membuat aplikasi interaktif tersendat.",
            "การอ่านหรือเขียนดิสก์หลายเมกะไบต์อย่างต่อเนื่องขณะใช้งานปกติ จะเพิ่มคิวของที่เก็บข้อมูล และทำให้แอปที่ใช้อยู่กระตุก",
        ],
        recommendation: [
            "Confirm whether a backup, Windows Update, antivirus scan, or compiler is running. For active development directories, consider a Windows 11 ReFS Dev Drive or scoped Defender exclusions.",
            "Pastikan apakah backup, Windows Update, pemindaian antivirus, atau compiler sedang berjalan. Untuk folder pengembangan aktif, pertimbangkan Dev Drive ReFS Windows 11 atau pengecualian Defender yang terbatas.",
            "ตรวจว่ามีการสำรองข้อมูล Windows Update การสแกนไวรัส หรือคอมไพเลอร์ทำงานอยู่หรือไม่ สำหรับโฟลเดอร์พัฒนา ให้พิจารณา ReFS Dev Drive ของ Windows 11 หรือข้อยกเว้น Defender แบบจำกัดขอบเขต",
        ],
    }
    HeavyMemory = "PROC-003" ("PROC-003") {
        title: [
            "{0} High-Memory Process(es) Above 1.5 GB Without EcoQoS",
            "{0} Proses Bermemori Besar di Atas 1,5 GB Tanpa EcoQoS",
            "มี {0} โปรเซสใช้หน่วยความจำเกิน 1.5 GB โดยไม่ใช้ EcoQoS",
        ],
        summary: [
            "One or more processes hold over 1.5 GB of private memory without Windows 11 Efficiency Mode (EcoQoS) enabled.",
            "Satu atau lebih proses menahan lebih dari 1,5 GB memori privat tanpa Mode Efisiensi Windows 11 (EcoQoS).",
            "มีโปรเซสอย่างน้อยหนึ่งรายการใช้หน่วยความจำส่วนตัวเกิน 1.5 GB โดยไม่ได้เปิดโหมดประสิทธิภาพของ Windows 11 (EcoQoS)",
        ],
        recommendation: [
            "For idle background apps (chat clients, secondary browsers, launchers), you can enable Efficiency Mode in Task Manager or close unused workspaces to free private RAM.",
            "Untuk aplikasi latar belakang yang menganggur (chat, browser kedua, launcher), aktifkan Mode Efisiensi di Task Manager atau tutup ruang kerja yang tidak dipakai untuk membebaskan RAM privat.",
            "สำหรับแอปเบื้องหลังที่ไม่ได้ใช้ (แชต เบราว์เซอร์สำรอง ตัวเปิดเกม) เปิดโหมดประสิทธิภาพใน Task Manager หรือปิดพื้นที่ทำงานที่ไม่ใช้เพื่อคืน RAM",
        ],
    }
    OsOnHdd = "STOR-001" ("STOR-001") {
        title: [
            "Windows 11 OS Drive Is a Rotational HDD",
            "Drive OS Windows 11 Adalah HDD Mekanis",
            "ไดรฟ์ระบบของ Windows 11 เป็น HDD แบบจานหมุน",
        ],
        summary: [
            "Windows Storage Query (Seek Penalty) indicates the operating system volume resides on a mechanical hard drive. Random 4K I/O on Windows 11 severely bottlenecks boot times, updates, and app launches on HDDs.",
            "Windows Storage Query (Seek Penalty) menunjukkan volume sistem operasi berada di hard disk mekanis. I/O acak 4K di Windows 11 sangat menghambat boot, pembaruan, dan pembukaan aplikasi pada HDD.",
            "Windows Storage Query (Seek Penalty) ระบุว่าระบบปฏิบัติการอยู่บนฮาร์ดดิสก์แบบจานหมุน การอ่านเขียนสุ่ม 4K บน HDD ทำให้การเริ่มระบบ การอัปเดต และการเปิดแอปช้าลงมาก",
        ],
        recommendation: [
            "Migrating Windows 11 to a SATA or NVMe SSD is the single highest-impact performance upgrade available for this system.",
            "Memindahkan Windows 11 ke SSD SATA atau NVMe adalah peningkatan performa paling berdampak untuk sistem ini.",
            "การย้าย Windows 11 ไปยัง SSD แบบ SATA หรือ NVMe คือการอัปเกรดที่เห็นผลมากที่สุดสำหรับเครื่องนี้",
        ],
    }
    LowFreeSpace = "STOR-002" ("STOR-002") {
        title: [
            "Low Free Space on {0} ({1}% Free)",
            "Ruang Kosong Rendah di {0} (Tersisa {1}%)",
            "พื้นที่ว่างเหลือน้อยบน {0} (ว่าง {1}%)",
        ],
        summary: [
            "When SSDs drop below ~10-15% free capacity, dynamic SLC write caches shrink and garbage collection slows down sharply—degrading write throughput, pagefile growth, and Windows Update performance.",
            "Saat ruang kosong SSD turun di bawah ~10-15%, cache tulis SLC dinamis mengecil dan garbage collection melambat tajam. Akibatnya kecepatan tulis, pertumbuhan pagefile, dan Windows Update terganggu.",
            "เมื่อ SSD เหลือพื้นที่ว่างต่ำกว่าประมาณ 10-15% แคชเขียน SLC จะเล็กลงและ garbage collection ช้าลงมาก ทำให้ความเร็วเขียน การขยาย pagefile และ Windows Update ช้าลง",
        ],
        recommendation: [
            "Free at least 15-20% capacity on this volume. Check System Forensics > Storage for safe-to-clean temporary and cache directories, or enable Windows Storage Sense.",
            "Kosongkan setidaknya 15-20% kapasitas volume ini. Lihat Forensik Sistem > Penyimpanan untuk folder sementara dan cache yang aman dibersihkan, atau aktifkan Storage Sense Windows.",
            "คืนพื้นที่อย่างน้อย 15-20% ของไดรฟ์นี้ ดูหน้า ข้อมูลเชิงลึกของระบบ > ที่เก็บข้อมูล สำหรับโฟลเดอร์ชั่วคราวและแคชที่ล้างได้อย่างปลอดภัย หรือเปิด Storage Sense",
        ],
    }
    DiskLatency = "STOR-003" ("STOR-003") {
        title: [
            "Elevated Disk Latency on Drive #{0} ({1} ms)",
            "Latensi Disk Tinggi pada Drive #{0} ({1} ms)",
            "ดิสก์ตอบสนองช้าบนไดรฟ์ #{0} ({1} ms)",
        ],
        summary: [
            "Physical disk read/write latency exceeded healthy thresholds during sampling, which directly manifests as system freezes and sluggish app loading.",
            "Latensi baca/tulis disk fisik melampaui ambang sehat selama pengambilan sampel, yang langsung terasa sebagai sistem membeku dan aplikasi lambat dibuka.",
            "ความหน่วงในการอ่านเขียนดิสก์เกินเกณฑ์ปกติระหว่างการสุ่มตัวอย่าง ซึ่งทำให้ระบบค้างและเปิดแอปช้าโดยตรง",
        ],
        recommendation: [
            "Check the Live Process Profiler for heavy disk writers, verify SSD free space and firmware health, and ensure storage controller drivers are up to date.",
            "Cari proses yang banyak menulis ke disk di profil proses langsung, periksa ruang kosong dan firmware SSD, serta pastikan driver kontroler penyimpanan terbaru.",
            "ดูโปรไฟล์โปรเซสแบบสดเพื่อหาโปรเซสที่เขียนดิสก์หนัก ตรวจพื้นที่ว่างและเฟิร์มแวร์ของ SSD และอัปเดตไดรเวอร์ตัวควบคุมที่เก็บข้อมูล",
        ],
    }
    TrimDisabled = "STOR-004/trim_disabled" ("STOR-004") {
        title: [
            "NTFS SSD TRIM (DisableDeleteNotify) Is Disabled",
            "TRIM SSD NTFS (DisableDeleteNotify) Nonaktif",
            "TRIM ของ SSD บน NTFS (DisableDeleteNotify) ถูกปิด",
        ],
        summary: [
            "Windows is configured not to send TRIM notifications to SSDs when files are deleted, which degrades write performance and accelerates NAND wear over time.",
            "Windows diatur untuk tidak mengirim notifikasi TRIM ke SSD saat file dihapus, sehingga kecepatan tulis menurun dan keausan NAND makin cepat.",
            "Windows ถูกตั้งค่าไม่ให้ส่งคำสั่ง TRIM ไปยัง SSD เมื่อลบไฟล์ ทำให้ความเร็วเขียนลดลงและ NAND สึกหรอเร็วขึ้น",
        ],
        recommendation: [
            "Re-enable TRIM from an elevated terminal using: fsutil behavior set DisableDeleteNotify 0",
            "Aktifkan kembali TRIM dari terminal administrator dengan: fsutil behavior set DisableDeleteNotify 0",
            "เปิด TRIM อีกครั้งจากเทอร์มินัลสิทธิ์ผู้ดูแลระบบด้วยคำสั่ง: fsutil behavior set DisableDeleteNotify 0",
        ],
    }
    DriveHot = "STOR-004/temperature" ("STOR-004") {
        title: [
            "High Storage Temperature on Drive #{0} ({1}°C)",
            "Suhu Penyimpanan Tinggi pada Drive #{0} ({1}°C)",
            "อุณหภูมิไดรฟ์ #{0} สูง ({1}°C)",
        ],
        summary: [
            "NVMe controllers aggressively thermal-throttle sequential and random throughput once temperatures pass ~70°C.",
            "Kontroler NVMe menurunkan kecepatan baca/tulis secara agresif setelah suhu melewati ~70°C.",
            "ตัวควบคุม NVMe จะลดความเร็วอ่านเขียนลงอย่างมากเมื่ออุณหภูมิเกินประมาณ 70°C",
        ],
        recommendation: [
            "Verify M.2 heatsink contact, case airflow, or laptop bottom vents.",
            "Periksa kontak heatsink M.2, aliran udara casing, atau ventilasi bawah laptop.",
            "ตรวจการสัมผัสของฮีตซิงก์ M.2 การไหลเวียนอากาศในเคส หรือช่องระบายอากาศใต้แล็ปท็อป",
        ],
    }
    Reclaimable = "STOR-005" ("STOR-005") {
        title: [
            "{0} of Safe-to-Clean Cache & Temporary Files Found",
            "Ditemukan {0} Cache & File Sementara yang Aman Dibersihkan",
            "พบแคชและไฟล์ชั่วคราวที่ล้างได้อย่างปลอดภัย {0}",
        ],
        summary: [
            "Accumulated temporary files, crash dumps, shader caches, or Recycle Bin items are occupying significant SSD space that could otherwise support healthy SLC caching.",
            "File sementara, crash dump, cache shader, atau isi Recycle Bin yang menumpuk memakai banyak ruang SSD yang seharusnya dapat menunjang cache SLC.",
            "ไฟล์ชั่วคราว ไฟล์ดัมป์ แคชเชเดอร์ หรือรายการในถังรีไซเคิลที่สะสมไว้ กำลังใช้พื้นที่ SSD จำนวนมาก ซึ่งควรเหลือไว้ให้แคช SLC",
        ],
        recommendation: [
            "Review System Forensics > Storage, then preview the cleanup in the Safe Remediator or use Windows Storage Sense.",
            "Tinjau Forensik Sistem > Penyimpanan, lalu pratinjau pembersihan di Perbaikan Aman atau gunakan Storage Sense Windows.",
            "ดูรายละเอียดในหน้า ข้อมูลเชิงลึกของระบบ > ที่เก็บข้อมูล แล้วดูตัวอย่างการล้างในหน้าแก้ไขอย่างปลอดภัย หรือใช้ Storage Sense",
        ],
    }
    KernelLatency = "KERN-001" ("KERN-001") {
        title: [
            "Elevated Kernel DPC / Interrupt Overhead ({0}%)",
            "Overhead DPC / Interrupt Kernel Tinggi ({0}%)",
            "ภาระ DPC / Interrupt ของเคอร์เนลสูง ({0}%)",
        ],
        summary: [
            "High Deferred Procedure Call (DPC) or Interrupt Service Routine (ISR) CPU time blocks normal user-mode threads, causing audio crackling, mouse stutter, and frame-time spikes.",
            "Waktu CPU yang tinggi untuk Deferred Procedure Call (DPC) atau Interrupt Service Routine (ISR) menahan thread biasa, sehingga suara pecah, mouse tersendat, dan frame-time melonjak.",
            "เวลา CPU ที่ใช้กับ Deferred Procedure Call (DPC) หรือ Interrupt Service Routine (ISR) สูง จะขวางเธรดปกติ ทำให้เสียงแตก เมาส์กระตุก และเฟรมไม่สม่ำเสมอ",
        ],
        recommendation: [
            "Update Wi-Fi, Ethernet, GPU, audio, and chipset drivers. Inspect high-latency drivers with Windows Performance Recorder (WPR) or LatencyMon if audio/input stutter persists.",
            "Perbarui driver Wi-Fi, Ethernet, GPU, audio, dan chipset. Bila suara atau input masih tersendat, periksa driver berlatensi tinggi dengan Windows Performance Recorder (WPR) atau LatencyMon.",
            "อัปเดตไดรเวอร์ Wi-Fi, Ethernet, GPU, เสียง และชิปเซ็ต หากยังกระตุก ให้ตรวจไดรเวอร์ที่หน่วงสูงด้วย Windows Performance Recorder (WPR) หรือ LatencyMon",
        ],
    }
    TimerPinned = "KERN-002" ("KERN-002") {
        title: [
            "System Timer Resolution Pinned at {0} ms",
            "Resolusi Timer Sistem Tertahan di {0} ms",
            "ความละเอียดตัวจับเวลาของระบบถูกตรึงไว้ที่ {0} ms",
        ],
        summary: [
            "An active application or background utility is requesting a high-resolution Windows clock interrupt. This is normal during games, video calls, or audio work, but while idle it prevents deeper CPU sleep states and increases laptop power draw.",
            "Sebuah aplikasi atau utilitas latar belakang meminta interrupt clock Windows beresolusi tinggi. Ini wajar saat bermain game, panggilan video, atau mengolah audio, tetapi saat menganggur hal ini mencegah CPU tidur lebih dalam dan menambah konsumsi daya laptop.",
            "มีแอปหรือโปรแกรมเบื้องหลังขอใช้สัญญาณนาฬิกาความละเอียดสูงของ Windows ซึ่งปกติขณะเล่นเกม ประชุมวิดีโอ หรือทำงานเสียง แต่ขณะไม่ได้ใช้งานจะทำให้ CPU หลับลึกไม่ได้ และแล็ปท็อปใช้พลังงานเพิ่ม",
        ],
        recommendation: [
            "Run `powercfg /energy` from an elevated terminal if you want to identify which background app (commonly browsers, RGB tools, or Electron apps) is holding the high-resolution timer request.",
            "Jalankan `powercfg /energy` dari terminal administrator bila ingin mengetahui aplikasi (umumnya browser, alat RGB, atau aplikasi Electron) yang menahan timer beresolusi tinggi.",
            "เรียก `powercfg /energy` จากเทอร์มินัลสิทธิ์ผู้ดูแลระบบ หากต้องการรู้ว่าแอปใด (มักเป็นเบราว์เซอร์ เครื่องมือ RGB หรือแอป Electron) ขอใช้ตัวจับเวลาความละเอียดสูงอยู่",
        ],
    }
    KernelCrashes = "KERN-003" ("KERN-003") {
        title: [
            "Recent Kernel Crashes, Minidumps, or Hardware Errors Detected (30 Days)",
            "Crash Kernel, Minidump, atau Error Perangkat Keras Terbaru Terdeteksi (30 Hari)",
            "พบเคอร์เนลขัดข้อง ไฟล์มินิดัมป์ หรือข้อผิดพลาดฮาร์ดแวร์ใน 30 วัน",
        ],
        summary: [
            "Windows recorded kernel-level crashes, unexpected power-loss restarts, or uncorrected WHEA hardware errors within the last 30 days. Repeated WHEA errors often indicate unstable CPU/RAM overclocking, PCIe link errors, or failing hardware.",
            "Windows mencatat crash tingkat kernel, restart mendadak karena daya terputus, atau error perangkat keras WHEA yang tidak terkoreksi dalam 30 hari terakhir. Error WHEA berulang sering menandakan overclock CPU/RAM yang tidak stabil, error link PCIe, atau perangkat keras yang mulai rusak.",
            "Windows บันทึกการขัดข้องระดับเคอร์เนล การรีสตาร์ตเพราะไฟดับ หรือข้อผิดพลาดฮาร์ดแวร์ WHEA ที่แก้ไขไม่ได้ ใน 30 วันที่ผ่านมา หากเกิดซ้ำมักหมายถึงโอเวอร์คล็อก CPU/RAM ไม่เสถียร ลิงก์ PCIe ผิดพลาด หรือฮาร์ดแวร์ใกล้เสีย",
        ],
        recommendation: [
            "Inspect recent minidumps with WinDbg (`!analyze -v`), revert unstable CPU undervolts or aggressive RAM overclocks, and update BIOS plus chipset/GPU drivers.",
            "Periksa minidump terbaru dengan WinDbg (`!analyze -v`), batalkan undervolt CPU atau overclock RAM yang tidak stabil, lalu perbarui BIOS serta driver chipset/GPU.",
            "ตรวจมินิดัมป์ล่าสุดด้วย WinDbg (`!analyze -v`) ยกเลิกการ undervolt CPU หรือโอเวอร์คล็อก RAM ที่ไม่เสถียร และอัปเดต BIOS พร้อมไดรเวอร์ชิปเซ็ต/GPU",
        ],
    }
    KernelCrashIdentified = "KERN-003/bugcheck" ("KERN-003") {
        title: [
            "Windows Crashed: {0}",
            "Windows Mengalami Crash: {0}",
            "Windows ขัดข้อง: {0}",
        ],
        summary: [
            "The Windows event log contains this stop code for the latest crash (blue screen) of the last 30 days. If a graphics card is named, the crash data refers to it. That does not prove whether its driver or the hardware is at fault.",
            "Event log Windows mencatat kode stop ini untuk crash (layar biru) terbaru dalam 30 hari terakhir. Bila nama kartu grafis disebutkan, data crash merujuk ke perangkat itu. Ini belum membuktikan apakah penyebabnya driver atau perangkat kerasnya.",
            "บันทึกเหตุการณ์ของ Windows มีรหัสหยุดนี้สำหรับการขัดข้อง (จอฟ้า) ล่าสุดใน 30 วันที่ผ่านมา หากมีชื่อการ์ดจอ แสดงว่าข้อมูลการขัดข้องอ้างถึงการ์ดนั้น แต่ยังไม่ยืนยันว่าสาเหตุคือไดรเวอร์หรือฮาร์ดแวร์",
        ],
        recommendation: [
            "If a graphics card is named, first update its driver from the website of the GPU or PC manufacturer. Otherwise look up the stop code and update BIOS and drivers. Revert overclocks and undervolts. If crashes continue, inspect the minidump with WinDbg (`!analyze -v`).",
            "Bila nama kartu grafis disebutkan, perbarui dulu drivernya dari situs pembuat GPU atau PC. Bila tidak, cari arti kode stop tersebut, lalu perbarui BIOS dan driver. Batalkan overclock dan undervolt. Bila crash berlanjut, periksa minidump dengan WinDbg (`!analyze -v`).",
            "หากมีชื่อการ์ดจอ ให้อัปเดตไดรเวอร์จากเว็บไซต์ของผู้ผลิต GPU หรือพีซีก่อน หากไม่มี ให้ค้นหารหัสหยุดนั้น แล้วอัปเดต BIOS และไดรเวอร์ ยกเลิกการโอเวอร์คล็อกและ undervolt หากยังขัดข้องอยู่ ให้ตรวจมินิดัมป์ด้วย WinDbg (`!analyze -v`)",
        ],
    }
    CorrectedHardwareErrors = "KERN-003/corrected" ("KERN-003") {
        title: [
            "{0} Corrected Hardware Error(s) Logged by WHEA (30 Days)",
            "{0} Error Perangkat Keras Terkoreksi Dicatat WHEA (30 Hari)",
            "WHEA บันทึกข้อผิดพลาดฮาร์ดแวร์ที่แก้ไขแล้ว {0} รายการ (30 วัน)",
        ],
        summary: [
            "The hardware detected and repaired these errors by itself, so no data was lost. Occasional corrected errors are normal, but a growing number points to a marginal PCIe link, memory module, or overclock.",
            "Perangkat keras mendeteksi dan memperbaiki sendiri error ini, jadi tidak ada data yang hilang. Error terkoreksi sesekali itu wajar, tetapi jumlah yang terus bertambah menandakan link PCIe, modul memori, atau overclock yang kurang stabil.",
            "ฮาร์ดแวร์ตรวจพบและแก้ไขข้อผิดพลาดเหล่านี้เอง จึงไม่มีข้อมูลสูญหาย เกิดบ้างเป็นครั้งคราวถือว่าปกติ แต่หากเพิ่มขึ้นเรื่อย ๆ อาจหมายถึงลิงก์ PCIe โมดูลหน่วยความจำ หรือโอเวอร์คล็อกที่ไม่เสถียร",
        ],
        recommendation: [
            "Update BIOS and chipset drivers and watch the trend. If the count keeps growing, revert overclocks and reseat the affected PCIe device or memory module.",
            "Perbarui BIOS dan driver chipset lalu pantau trennya. Bila jumlahnya terus naik, batalkan overclock dan pasang ulang perangkat PCIe atau modul memori yang terdampak.",
            "อัปเดต BIOS และไดรเวอร์ชิปเซ็ตแล้วติดตามแนวโน้ม หากยังเพิ่มขึ้น ให้ยกเลิกโอเวอร์คล็อกและถอดใส่อุปกรณ์ PCIe หรือโมดูลหน่วยความจำที่เกี่ยวข้องใหม่",
        ],
    }
    VramPressure = "GPU-001" ("GPU-001") {
        title: [
            "GPU VRAM Pressure on {0}",
            "Tekanan VRAM GPU pada {0}",
            "VRAM ของ GPU ใกล้เต็มบน {0}",
        ],
        summary: [
            "Dedicated video memory is nearly full or spilling heavily over PCIe into slower system RAM, which causes severe frame-time stuttering in games and GPU-accelerated apps.",
            "Memori video khusus hampir penuh atau banyak meluap lewat PCIe ke RAM sistem yang lebih lambat, sehingga game dan aplikasi berakselerasi GPU tersendat parah.",
            "หน่วยความจำวิดีโอเฉพาะเกือบเต็ม หรือล้นผ่าน PCIe ไปยัง RAM ของระบบที่ช้ากว่า ทำให้เกมและแอปที่ใช้ GPU กระตุกอย่างรุนแรง",
        ],
        recommendation: [
            "Close idle GPU-accelerated browser tabs, overlays, or background renderers, or lower texture/VRAM allocation settings in heavy workloads.",
            "Tutup tab browser, overlay, atau renderer latar belakang yang memakai GPU tetapi menganggur, atau turunkan pengaturan tekstur/VRAM pada beban kerja berat.",
            "ปิดแท็บเบราว์เซอร์ โอเวอร์เลย์ หรือตัวเรนเดอร์เบื้องหลังที่ใช้ GPU แต่ไม่ได้ใช้งาน หรือลดการตั้งค่าเท็กซ์เจอร์/VRAM ในงานหนัก",
        ],
    }
    RefreshMismatch = "GPU-002" ("GPU-002") {
        title: [
            "{0} Display(s) Running Below Native Maximum Refresh Rate",
            "{0} Layar Berjalan di Bawah Refresh Rate Maksimumnya",
            "มี {0} จอภาพทำงานต่ำกว่าอัตรารีเฟรชสูงสุด",
        ],
        summary: [
            "Windows is driving a high-refresh-rate display below the highest refresh rate it natively supports at the current resolution—a very common cause of sluggish desktop feel after driver updates.",
            "Windows menjalankan layar ber-refresh rate tinggi di bawah nilai tertinggi yang didukung pada resolusi saat ini. Ini penyebab umum desktop terasa lamban setelah pembaruan driver.",
            "Windows ใช้จอที่รองรับอัตรารีเฟรชสูงในค่าที่ต่ำกว่าค่าสูงสุดของความละเอียดปัจจุบัน ซึ่งเป็นสาเหตุที่พบบ่อยของอาการหน้าจอหน่วงหลังอัปเดตไดรเวอร์",
        ],
        recommendation: [
            "Open Windows Settings > System > Display > Advanced display and select your monitor's native refresh rate (note: laptops on battery may intentionally lower refresh rate for battery savings).",
            "Buka Pengaturan Windows > Sistem > Tampilan > Tampilan lanjutan, lalu pilih refresh rate asli monitor (catatan: laptop yang memakai baterai bisa sengaja menurunkannya untuk menghemat daya).",
            "เปิด การตั้งค่า Windows > ระบบ > จอแสดงผล > จอแสดงผลขั้นสูง แล้วเลือกอัตรารีเฟรชสูงสุดของจอ (หมายเหตุ: แล็ปท็อปที่ใช้แบตเตอรี่อาจลดค่าลงเพื่อประหยัดพลังงาน)",
        ],
    }
    GpuTdr = "GPU-003" ("GPU-003") {
        title: [
            "GPU Driver Timeout & Recovery (TDR Event 4101) Logged {0} Time(s)",
            "Timeout & Pemulihan Driver GPU (TDR Event 4101) Tercatat {0} Kali",
            "ไดรเวอร์ GPU หยุดตอบสนองและกู้คืน (TDR Event 4101) {0} ครั้ง",
        ],
        summary: [
            "Windows had to reset your graphics driver because the GPU stopped responding for over 2 seconds (Timeout Detection and Recovery), causing black screens, app freezes, or game crashes.",
            "Windows harus mereset driver grafis karena GPU tidak merespons lebih dari 2 detik (Timeout Detection and Recovery), yang menyebabkan layar hitam, aplikasi membeku, atau game crash.",
            "Windows ต้องรีเซ็ตไดรเวอร์กราฟิกเพราะ GPU ไม่ตอบสนองเกิน 2 วินาที (Timeout Detection and Recovery) ทำให้จอดำ แอปค้าง หรือเกมขัดข้อง",
        ],
        recommendation: [
            "Perform a clean GPU driver reinstall, verify GPU temperatures and power cables, and disable any unstable GPU core/memory overclocks.",
            "Pasang ulang driver GPU secara bersih, periksa suhu dan kabel daya GPU, serta matikan overclock core/memori GPU yang tidak stabil.",
            "ติดตั้งไดรเวอร์ GPU ใหม่แบบสะอาด ตรวจอุณหภูมิและสายไฟของ GPU และยกเลิกโอเวอร์คล็อกที่ไม่เสถียร",
        ],
    }
    DwmMemory = "GPU-004" ("GPU-004") {
        title: [
            "Elevated Desktop Window Manager (dwm.exe) Memory Footprint ({0})",
            "Pemakaian Memori Desktop Window Manager (dwm.exe) Tinggi ({0})",
            "Desktop Window Manager (dwm.exe) ใช้หน่วยความจำสูง ({0})",
        ],
        summary: [
            "Desktop Window Manager (dwm.exe) is holding an unusually large amount of memory, often linked to Intel/NVIDIA graphics driver leaks over multi-day uptimes or heavy multi-monitor overlays.",
            "Desktop Window Manager (dwm.exe) menahan memori dalam jumlah tidak biasa, sering terkait kebocoran driver grafis Intel/NVIDIA setelah menyala berhari-hari atau overlay multi-monitor yang berat.",
            "Desktop Window Manager (dwm.exe) ใช้หน่วยความจำมากผิดปกติ มักเกี่ยวกับไดรเวอร์กราฟิก Intel/NVIDIA รั่วเมื่อเปิดเครื่องหลายวัน หรือโอเวอร์เลย์หลายจอที่หนัก",
        ],
        recommendation: [
            "Update your iGPU and discrete GPU drivers and reboot periodically if dwm.exe memory grows over long sessions.",
            "Perbarui driver GPU terintegrasi dan diskret, lalu reboot berkala bila memori dwm.exe terus naik pada sesi panjang.",
            "อัปเดตไดรเวอร์ GPU ทั้งในตัวและแยก และรีบูตเป็นระยะหากหน่วยความจำของ dwm.exe เพิ่มขึ้นเมื่อใช้งานนาน",
        ],
    }
    PowerSaverOnAc = "PWR-001/power_saver_on_ac" ("PWR-001") {
        title: [
            "Power Saver Plan Active While Plugged Into AC Power",
            "Paket Hemat Daya Aktif Saat Terhubung ke Listrik",
            "ใช้แผนประหยัดพลังงานขณะเสียบปลั๊กอยู่",
        ],
        summary: [
            "The Windows Power Saver scheme caps CPU turbo responsiveness and aggressively parks cores even though the machine is connected to wall power.",
            "Skema Hemat Daya Windows membatasi turbo CPU dan memarkir core secara agresif walaupun komputer terhubung ke listrik.",
            "แผนประหยัดพลังงานของ Windows จำกัดเทอร์โบของ CPU และพักคอร์อย่างมาก แม้เครื่องจะเสียบปลั๊กอยู่",
        ],
        recommendation: [
            "Switch Windows Power Mode to Balanced or Best Performance while plugged in via Settings > System > Power & battery.",
            "Ubah Mode Daya Windows ke Seimbang atau Performa Terbaik saat terhubung listrik melalui Pengaturan > Sistem > Daya & baterai.",
            "เปลี่ยนโหมดพลังงานเป็นสมดุลหรือประสิทธิภาพสูงสุดขณะเสียบปลั๊ก ที่ การตั้งค่า > ระบบ > พลังงานและแบตเตอรี่",
        ],
    }
    PerformanceOnBattery = "PWR-001/performance_on_battery" ("PWR-001") {
        title: [
            "{0} Plan Active While Running on Battery",
            "Paket {0} Aktif Saat Memakai Baterai",
            "ใช้แผน {0} ขณะใช้แบตเตอรี่",
        ],
        summary: [
            "Running a High or Ultimate Performance plan on battery prevents deep processor idle states, rapidly draining battery and raising fan noise.",
            "Paket High atau Ultimate Performance saat memakai baterai mencegah prosesor tidur dalam, sehingga baterai cepat habis dan kipas lebih berisik.",
            "การใช้แผน High หรือ Ultimate Performance ขณะใช้แบตเตอรี่ ทำให้ CPU เข้าสู่สถานะหลับลึกไม่ได้ แบตเตอรี่จึงหมดเร็วและพัดลมดังขึ้น",
        ],
        recommendation: [
            "Switch to Balanced power mode when unplugged to improve battery life and thermals.",
            "Beralihlah ke mode daya Seimbang saat tidak terhubung listrik agar baterai lebih awet dan suhu lebih rendah.",
            "เปลี่ยนเป็นโหมดสมดุลเมื่อไม่ได้เสียบปลั๊ก เพื่อยืดอายุการใช้งานแบตเตอรี่และลดความร้อน",
        ],
    }
    BatteryWear = "PWR-002/wear" ("PWR-002") {
        title: [
            "Significant Battery Capacity Wear ({0}% Health Remaining)",
            "Kapasitas Baterai Menurun Signifikan (Kesehatan Tersisa {0}%)",
            "แบตเตอรี่เสื่อมมาก (สุขภาพคงเหลือ {0}%)",
        ],
        summary: [
            "The laptop battery retains less than 75% of its original design capacity. Degraded cells can also trigger aggressive OEM firmware power throttling under peak load.",
            "Baterai laptop menyimpan kurang dari 75% kapasitas rancangan aslinya. Sel yang menurun juga dapat memicu firmware OEM membatasi daya secara agresif saat beban puncak.",
            "แบตเตอรี่เก็บพลังงานได้น้อยกว่า 75% ของความจุที่ออกแบบไว้ เซลล์ที่เสื่อมอาจทำให้เฟิร์มแวร์ของผู้ผลิตจำกัดพลังงานอย่างมากเมื่อใช้งานหนัก",
        ],
        recommendation: [
            "Check OEM battery charge-limit settings (e.g., 80% cap when mostly plugged in) and consider replacing the battery if runtime or sudden power drops affect daily work.",
            "Periksa pengaturan batas pengisian dari OEM (misalnya 80% bila lebih sering terhubung listrik), dan pertimbangkan mengganti baterai bila daya tahan atau mati mendadak mengganggu pekerjaan.",
            "ตรวจการตั้งค่าจำกัดการชาร์จของผู้ผลิต (เช่น 80% หากเสียบปลั๊กเป็นส่วนใหญ่) และพิจารณาเปลี่ยนแบตเตอรี่หากใช้งานได้สั้นหรือเครื่องดับกะทันหัน",
        ],
    }
    BatteryDischarge = "PWR-002/discharge" ("PWR-002") {
        title: [
            "High Battery Discharge Rate Detected ({0} W)",
            "Laju Pengurasan Baterai Tinggi Terdeteksi ({0} W)",
            "แบตเตอรี่คายประจุเร็ว ({0} W)",
        ],
        summary: [
            "The system is drawing over 18 W from the battery during inspection, pointing to an active discrete GPU wake, high screen brightness, or runaway background CPU task.",
            "Sistem menarik lebih dari 18 W dari baterai selama pemeriksaan, yang mengarah ke GPU diskret yang aktif, layar terlalu terang, atau tugas CPU latar belakang yang tidak terkendali.",
            "ระบบใช้พลังงานจากแบตเตอรี่เกิน 18 W ระหว่างการตรวจ อาจเกิดจาก GPU แยกทำงานอยู่ หน้าจอสว่างมาก หรืองานเบื้องหลังใช้ CPU ผิดปกติ",
        ],
        recommendation: [
            "Inspect the Live Process Profiler for active background CPU/GPU users and check whether an app is keeping a discrete GPU awake on battery.",
            "Periksa profil proses langsung untuk melihat pemakai CPU/GPU di latar belakang, dan cek apakah ada aplikasi yang membuat GPU diskret tetap aktif saat memakai baterai.",
            "ดูโปรไฟล์โปรเซสแบบสดเพื่อหางานเบื้องหลังที่ใช้ CPU/GPU และตรวจว่ามีแอปใดทำให้ GPU แยกทำงานขณะใช้แบตเตอรี่",
        ],
    }
    StandbyChurn = "PWR-003" ("PWR-003") {
        title: [
            "Frequent Modern Standby (S0ix) Wake Churn ({0} Exits in 7 Days)",
            "Modern Standby (S0ix) Sering Terbangun ({0} Kali dalam 7 Hari)",
            "Modern Standby (S0ix) ตื่นบ่อย ({0} ครั้งใน 7 วัน)",
        ],
        summary: [
            "Your laptop exited Modern Standby frequently over the past week, a common driver of warm-bag battery drain on Windows 11 laptops.",
            "Laptop Anda sering keluar dari Modern Standby selama seminggu terakhir, penyebab umum baterai terkuras dan laptop panas di dalam tas.",
            "แล็ปท็อปของคุณออกจาก Modern Standby บ่อยในสัปดาห์ที่ผ่านมา ซึ่งเป็นสาเหตุที่พบบ่อยของแบตเตอรี่หมดและเครื่องร้อนในกระเป๋า",
        ],
        recommendation: [
            "Run `powercfg /sleepstudy` from an elevated terminal to inspect which driver or wake timer is interrupting sleep, or use Hibernate for long travel periods.",
            "Jalankan `powercfg /sleepstudy` dari terminal administrator untuk melihat driver atau wake timer yang mengganggu tidur, atau gunakan Hibernasi untuk perjalanan panjang.",
            "เรียก `powercfg /sleepstudy` จากเทอร์มินัลสิทธิ์ผู้ดูแลระบบ เพื่อดูว่าไดรเวอร์หรือตัวตั้งเวลาปลุกใดรบกวนการหลับ หรือใช้ไฮเบอร์เนตเมื่อเดินทางนาน",
        ],
    }
    NetworkAnomaly = "NET-001" ("NET-001") {
        title: [
            "Network Interface Anomaly on {0}",
            "Anomali Antarmuka Jaringan pada {0}",
            "การเชื่อมต่อเครือข่ายผิดปกติบน {0}",
        ],
        summary: [
            "Elevated NIC packet errors/discards or a degraded wired link speed causes choppy web apps, slow file transfers, and high-latency stalls often mistaken for PC lag.",
            "Error atau paket terbuang yang tinggi pada NIC, atau kecepatan kabel yang turun, membuat aplikasi web tersendat, transfer file lambat, dan jeda latensi yang sering dikira PC lemot.",
            "แพ็กเก็ตผิดพลาดหรือถูกทิ้งจำนวนมาก หรือความเร็วสายที่ลดลง ทำให้เว็บแอปสะดุด โอนไฟล์ช้า และเกิดอาการหน่วงที่มักเข้าใจผิดว่าเครื่องช้า",
        ],
        recommendation: [
            "Check Ethernet cable/port quality (Cat5e/Cat6 for 1 Gbps), update your NIC/Wi-Fi driver, and verify router/switch port negotiation.",
            "Periksa kualitas kabel/port Ethernet (Cat5e/Cat6 untuk 1 Gbps), perbarui driver NIC/Wi-Fi, dan pastikan negosiasi port router/switch.",
            "ตรวจคุณภาพสายและพอร์ต Ethernet (Cat5e/Cat6 สำหรับ 1 Gbps) อัปเดตไดรเวอร์ NIC/Wi-Fi และตรวจการเจรจาความเร็วของพอร์ตเราเตอร์หรือสวิตช์",
        ],
    }
    DiskErrors = "REL-001" ("REL-001") {
        title: [
            "{0} Storage / NTFS I/O Error Event(s) Logged in Past 14 Days",
            "{0} Event Error I/O Penyimpanan / NTFS Tercatat dalam 14 Hari",
            "พบข้อผิดพลาด I/O ของที่เก็บข้อมูล / NTFS {0} รายการใน 14 วัน",
        ],
        summary: [
            "Windows System Event Log recorded disk bad-block, paging, or NVMe/SATA I/O retry errors (Event IDs 7, 51, 55, or 153). Repeated storage controller retries cause multi-second freezes and are an early sign of drive or cable degradation.",
            "System Event Log Windows mencatat error bad block, paging, atau pengulangan I/O NVMe/SATA (Event ID 7, 51, 55, atau 153). Pengulangan berkali-kali membuat sistem membeku beberapa detik dan merupakan tanda awal drive atau kabel menurun.",
            "System Event Log ของ Windows บันทึกข้อผิดพลาดบล็อกเสีย การเพจ หรือการลอง I/O ซ้ำของ NVMe/SATA (Event ID 7, 51, 55 หรือ 153) การลองซ้ำบ่อย ๆ ทำให้เครื่องค้างหลายวินาที และเป็นสัญญาณแรกของไดรฟ์หรือสายที่เสื่อม",
        ],
        recommendation: [
            "Back up critical files immediately, inspect full drive SMART health using your SSD vendor utility, and check SATA/M.2 seating and firmware updates.",
            "Segera cadangkan file penting, periksa kesehatan SMART drive dengan utilitas pembuat SSD, dan cek pemasangan SATA/M.2 serta pembaruan firmware.",
            "สำรองไฟล์สำคัญทันที ตรวจสุขภาพ SMART ของไดรฟ์ด้วยเครื่องมือของผู้ผลิต SSD และตรวจการเสียบ SATA/M.2 พร้อมอัปเดตเฟิร์มแวร์",
        ],
    }
    AppCrashes = "REL-002" ("REL-002") {
        title: [
            "Repeated Application Crash/Hang Storm Across {0} App(s)",
            "Crash/Hang Berulang pada {0} Aplikasi",
            "มี {0} แอปขัดข้องหรือค้างซ้ำหลายครั้ง",
        ],
        summary: [
            "Windows recorded five or more crashes or hangs for the same executable within 14 days. Background crash-restart loops continuously trigger Windows Error Reporting (WerFault.exe) and waste CPU/disk I/O.",
            "Windows mencatat lima atau lebih crash atau hang untuk program yang sama dalam 14 hari. Siklus crash dan mulai ulang di latar belakang terus memicu Windows Error Reporting (WerFault.exe) serta membuang CPU dan I/O disk.",
            "Windows บันทึกว่าโปรแกรมเดียวกันขัดข้องหรือค้างตั้งแต่ห้าครั้งขึ้นไปใน 14 วัน การขัดข้องแล้วเริ่มใหม่วนซ้ำจะเรียก Windows Error Reporting (WerFault.exe) ตลอด และสิ้นเปลือง CPU กับ I/O ของดิสก์",
        ],
        recommendation: [
            "Update, repair, or disable the repeatedly crashing application(s) listed above, and inspect Event Viewer > Application for the faulting module DLL.",
            "Perbarui, perbaiki, atau nonaktifkan aplikasi yang berulang kali crash di atas, lalu periksa Event Viewer > Application untuk mengetahui modul DLL penyebabnya.",
            "อัปเดต ซ่อมแซม หรือปิดแอปที่ขัดข้องซ้ำในรายการด้านบน และดู Event Viewer > Application เพื่อหาโมดูล DLL ที่เป็นต้นเหตุ",
        ],
    }
    WslUncapped = "REL-003/wsl_uncapped" ("REL-003") {
        title: [
            "WSL2 (vmmem) Holding {0} ({1}% of RAM) With No .wslconfig Cap",
            "WSL2 (vmmem) Menahan {0} ({1}% RAM) Tanpa Batas .wslconfig",
            "WSL2 (vmmem) ใช้ {0} ({1}% ของ RAM) โดยไม่มีขีดจำกัดใน .wslconfig",
        ],
        summary: [
            "WSL2 defaults to reserving up to 50% of host physical RAM and can retain cached Linux pages until explicitly capped or reclaimed.",
            "Secara bawaan WSL2 dapat memakai hingga 50% RAM fisik host dan dapat menahan cache halaman Linux sampai dibatasi atau dilepas secara eksplisit.",
            "โดยค่าเริ่มต้น WSL2 ใช้ RAM ของเครื่องได้สูงสุด 50% และอาจเก็บแคชของ Linux ไว้จนกว่าจะจำกัดหรือคืนหน่วยความจำอย่างชัดเจน",
        ],
        recommendation: [
            "Create %USERPROFILE%\\.wslconfig with `[wsl2]` -> `memory=8GB` (adjust to your RAM) and `[experimental]` -> `autoMemoryReclaim=gradual` to keep host Windows responsive.",
            "Buat %USERPROFILE%\\.wslconfig dengan `[wsl2]` -> `memory=8GB` (sesuaikan dengan RAM Anda) dan `[experimental]` -> `autoMemoryReclaim=gradual` agar Windows tetap responsif.",
            "สร้าง %USERPROFILE%\\.wslconfig โดยใส่ `[wsl2]` -> `memory=8GB` (ปรับตาม RAM ของคุณ) และ `[experimental]` -> `autoMemoryReclaim=gradual` เพื่อให้ Windows ยังตอบสนองได้ดี",
        ],
    }
    DefenderLoad = "REL-003/defender_load" ("REL-003") {
        title: [
            "High Windows Defender (MsMpEng.exe) Scan Load During Audit",
            "Beban Pemindaian Windows Defender (MsMpEng.exe) Tinggi Selama Audit",
            "Windows Defender (MsMpEng.exe) สแกนหนักระหว่างการตรวจ",
        ],
        summary: [
            "Microsoft Defender Antivirus generated significant CPU or disk I/O during sampling. On developer machines, real-time scanning of build artifact folders (target/, node_modules/) heavily slows compilation.",
            "Microsoft Defender Antivirus menghasilkan beban CPU atau I/O disk yang besar selama pengambilan sampel. Pada mesin pengembang, pemindaian real-time folder hasil build (target/, node_modules/) sangat memperlambat kompilasi.",
            "Microsoft Defender Antivirus ใช้ CPU หรือ I/O ของดิสก์มากระหว่างการสุ่มตัวอย่าง บนเครื่องนักพัฒนา การสแกนโฟลเดอร์ผลลัพธ์การบิลด์ (target/, node_modules/) ทำให้คอมไพล์ช้าลงมาก",
        ],
        recommendation: [
            "Keep Defender enabled for security. For heavy code repositories, use a Windows 11 ReFS Dev Drive (which enables Defender Performance Mode safely).",
            "Biarkan Defender aktif demi keamanan. Untuk repositori kode yang besar, gunakan Dev Drive ReFS Windows 11 (yang mengaktifkan Mode Performa Defender dengan aman).",
            "ควรเปิด Defender ไว้เพื่อความปลอดภัย สำหรับโค้ดขนาดใหญ่ ให้ใช้ ReFS Dev Drive ของ Windows 11 ซึ่งเปิดโหมดประสิทธิภาพของ Defender ได้อย่างปลอดภัย",
        ],
    }
}
