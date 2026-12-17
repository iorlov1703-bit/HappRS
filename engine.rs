use super::*;
use std::io::{BufRead, BufReader, Read};
use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::sync::mpsc;
#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: usize,
        action: *const u16,
        path: *const u16,
        args: *const u16,
        dir: *const u16,
        show: i32,
    ) -> isize;
}
#[link(name = "kernel32")]
extern "system" {
    fn AttachConsole(pid: u32) -> i32;
    fn FreeConsole() -> i32;
    fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
    fn SetConsoleCtrlHandler(f: extern "system" fn(u32) -> i32, enable: i32) -> i32;
}
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(h: usize, p: *mut u8, n: u32, flags: u32) -> i32;
}
fn unique() -> String {
    let mut b = [0; 16];
    assert_eq!(unsafe { BCryptGenRandom(0, b.as_mut_ptr(), 16, 2) }, 0);
    format!("{:032x}", u128::from_le_bytes(b))
}
fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
extern "system" fn ignore(_: u32) -> i32 {
    1
}
struct Bundle {
    dir: PathBuf,
    locks: Vec<fs::File>,
}
impl Drop for Bundle {
    fn drop(&mut self) {
        self.locks.clear();
        for f in ["xray.exe", "wintun.dll"] {
            let _ = fs::remove_file(self.dir.join(f));
        }
        let _ = fs::remove_dir(&self.dir);
    }
}
impl Bundle {
    fn new() -> std::io::Result<Self> {
        let dir = std::env::temp_dir().join(format!("HappRS-{}", unique()));
        fs::create_dir(&dir)?;
        let mut b = Self { dir, locks: vec![] };
        for (f, data) in [
            (
                "xray.exe",
                include_bytes!("xray.exe.gz").as_slice(),
            ),
            (
                "wintun.dll",
                include_bytes!("wintun.dll.gz").as_slice(),
            ),
        ] {
            let mut bytes = Vec::new();
            flate2::read::GzDecoder::new(data).read_to_end(&mut bytes)?;
            let path = b.dir.join(f);
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .share_mode(0)
                .open(&path)?
                .write_all(&bytes)?;
            let mut lock = fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&path)?;
            let mut verify = Vec::new();
            lock.read_to_end(&mut verify)?;
            if verify != bytes {
                return Err(std::io::Error::other("integrity"));
            }
            b.locks.push(lock)
        }
        Ok(b)
    }
}
pub struct Engine {
    child: Child,
    _files: Bundle,
}
impl Drop for Engine {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_some() {
            return;
        }
        unsafe {
            FreeConsole();
            if AttachConsole(self.child.id()) != 0 {
                SetConsoleCtrlHandler(ignore, 1);
                GenerateConsoleCtrlEvent(1, 0);
                for _ in 0..40 {
                    thread::sleep(Duration::from_millis(50));
                    if self.child.try_wait().ok().flatten().is_some() {
                        break;
                    }
                }
                FreeConsole();
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn net_config(profile: &V, tun: bool) -> R<V> {
    if !matches!(
        profile["protocol"].as_str(),
        Some("vless" | "trojan" | "socks" | "http" | "vmess")
    ) {
        return Err("Неподдерживаемый протокол".into());
    }
    let inbound = if tun {
        json!({"tag":"vpn","protocol":"tun","settings":{"name":"HappRS","desc":"Happ RS","mtu":1400,"gateway":["172.30.198.1/30","fd17:ac30:198::1/126"],"dns":["1.1.1.1","1.0.0.1"],"autoSystemRoutingTable":["0.0.0.0/0","::/0"],"autoOutboundsInterface":"auto","autoSystemWfpBlockLeak":["dns","misconfigtun"]}})
    } else {
        json!({"listen":"127.0.0.1","port":17891,"protocol":"http","settings":{}})
    };
    let mut out = profile.clone();
    if tun {
        let srv = if out["settings"]["vnext"].is_array() {
            "vnext"
        } else {
            "servers"
        };
        let address = &mut out["settings"][srv][0]["address"];
        let host = address.as_str().ok_or("Нет адреса")?;
        if host.parse::<std::net::IpAddr>().is_err() {
            let ip = (host, 0)
                .to_socket_addrs()
                .map_err(|_| "Не найден адрес сервера")?
                .min_by_key(|s| s.is_ipv6())
                .ok_or("Ошибка DNS")?
                .ip();
            *address = json!(ip.to_string());
        }
    }
    Ok(json!({"log":{"loglevel":"warning"},"inbounds":[inbound],"outbounds":[out]}))
}
fn diagnosis(line: &str) -> Option<&'static str> {
    let t = line.to_lowercase();
    for (keys, text) in [
        (
            &["unable to block", "wfp"][..],
            "Windows не включила защиту от утечек (WFP). Проверьте службу базовой фильтрации.",
        ),
        (
            &["unable to set dns"],
            "Не удалось назначить DNS адаптеру HappRS.",
        ),
        (
            &[
                "unable to set routes",
                "unable to set ips",
                "unable to set metric",
            ],
            "Windows не настроила маршруты или адреса HappRS. Проверьте сетевые адаптеры.",
        ),
        (
            &["access is denied", "отказано в доступе"],
            "Windows отказала в доступе. Проверьте права администратора.",
        ),
        (
            &["wintun", "create adapter", "start tun", "open tun"],
            "Не удалось открыть адаптер Wintun. Проверьте драйвер и другие VPN.",
        ),
        (
            &["failed to load config", "failed to build", "invalid config"],
            "Xray отклонил параметры профиля. Обновите подписку или импортируйте сервер заново.",
        ),
        (
            &["address already in use", "only one usage"],
            "Сетевой адрес или порт уже занят другим процессом.",
        ),
    ] {
        if keys.iter().any(|k| t.contains(k)) {
            return Some(text);
        }
    }
    None
}
fn start_core(profile: &V, tun: bool, check: bool) -> R<Engine> {
    let cfg = net_config(profile, tun)?;
    let b = Bundle::new().map_err(|_| "Не удалось распаковать компоненты Xray")?;
    let mut cmd = Command::new(b.dir.join("xray.exe"));
    cmd.current_dir(&b.dir).arg("run");
    if check {
        cmd.arg("-test");
    }
    let child = cmd
        .args(["-c", "stdin:"])
        .creation_flags(HIDE)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "Не удалось запустить Xray")?;
    let mut e = Engine { child, _files: b };
    let (tx, rx) = mpsc::channel();
    let pipes: [Box<dyn Read + Send>; 2] = [
        Box::new(e.child.stdout.take().unwrap()),
        Box::new(e.child.stderr.take().unwrap()),
    ];
    for pipe in pipes {
        let tx = tx.clone();
        thread::spawn(move || {
            for bytes in BufReader::new(pipe).split(b'\n').map_while(Result::ok) {
                let line = String::from_utf8_lossy(&bytes);
                if line.contains("Xray ") && line.contains("started") {
                    let _ = tx.send(Ok(()));
                } else if let Some(reason) = diagnosis(&line) {
                    let _ = tx.send(Err(reason));
                }
            }
        });
    }
    drop(tx);
    write!(e.child.stdin.take().unwrap(), "{}", cfg).map_err(|_| "Ошибка конфигурации")?;
    if check && e.child.wait().is_ok_and(|s| s.success()) {
        return Ok(e);
    }
    let limit = Instant::now() + Duration::from_secs(if tun { 45 } else { 12 });
    let mut reason = None;
    loop {
        match rx.recv_timeout(limit.saturating_duration_since(Instant::now())) {
            Ok(Ok(())) if !check && matches!(e.child.try_wait(), Ok(None)) => return Ok(e),
            Ok(Err(text)) => reason = Some(text),
            Ok(_) => (),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err("Xray не подтвердил запуск вовремя. Повторите подключение.".into())
            }
            Err(_) => break,
        }
    }
    let code = e
        .child
        .try_wait()
        .ok()
        .flatten()
        .and_then(|s| s.code())
        .unwrap_or(-1);
    Err(format!(
        "{} (код {})",
        reason.unwrap_or("Xray завершился при запуске"),
        code
    ))
}
pub enum Session {
    Local(Engine, bool),
    Tun(TcpStream),
}
impl Session {
    pub fn ended(&mut self) -> bool {
        match self {
            Self::Local(e, _) => e.child.try_wait().ok().flatten().is_some(),
            Self::Tun(s) => match s.peek(&mut [0]) {
                Err(e) => e.kind() != std::io::ErrorKind::WouldBlock,
                Ok(n) => n == 0,
            },
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        match self {
            Self::Local(_, true) => reset(),
            Self::Tun(s) => {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = s.shutdown(std::net::Shutdown::Write);
                let _ = s.read(&mut [0]);
            }
            _ => (),
        }
    }
}
pub fn proxy(p: &V) -> R<Session> {
    Ok(Session::Local(start_core(p, false, false)?, false))
}
fn happ_route() -> bool {
    use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::AF_UNSPEC};
    unsafe {
        let mut table = std::ptr::null_mut();
        if GetIpForwardTable2(AF_UNSPEC, &mut table) != 0 || table.is_null() {
            return false;
        }
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let found = rows.iter().any(|row| {
            let mut name = [0u16; 257];
            row.DestinationPrefix.PrefixLength == 0
                && ConvertInterfaceLuidToAlias(&row.InterfaceLuid, name.as_mut_ptr(), name.len())
                    == 0
                && String::from_utf16_lossy(&name)
                    .trim_end_matches(char::from(0))
                    .eq_ignore_ascii_case("happ-xray")
        });
        FreeMibTable(table.cast());
        found
    }
}
#[test]
fn inspect_routes() {
    println!("happ-xray default route: {}", happ_route());
}
// Windows inherits FIONBIO from the listener. Timeouts only apply to blocking reads.
fn tun_handshake(s: &mut TcpStream, nonce: &[u8]) -> R<bool> {
    s.set_nonblocking(false)
        .map_err(|_| "Не удалось включить ожидание ответа TUN")?;
    s.set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| "Ошибка таймера TUN")?;
    let mut buf = [0; 32];
    if s.read_exact(&mut buf).is_err() || buf != nonce {
        return Ok(false);
    }
    s.set_read_timeout(Some(Duration::from_secs(70)))
        .map_err(|_| "Ошибка таймера TUN")?;
    let mut status = [0];
    s.read_exact(&mut status).map_err(|e| match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            "Служба TUN не ответила за 70 секунд.".to_owned()
        }
        std::io::ErrorKind::UnexpectedEof => "Служба TUN завершилась до запуска Xray.".to_owned(),
        _ => format!("Связь со службой TUN прервана. {}", e),
    })?;
    if status[0] != 1 {
        let mut buf = Vec::new();
        s.set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| "Ошибка таймера TUN")?;
        let _ = s.take(1024).read_to_end(&mut buf);
        return Err(if buf.is_empty() {
            "Служба TUN остановлена".into()
        } else {
            String::from_utf8_lossy(&buf).into_owned()
        });
    }
    s.set_nonblocking(true)
        .map_err(|_| "Не удалось включить наблюдение за TUN")?;
    Ok(true)
}
pub fn elevated(expected: &V) -> R<Session> {
    if happ_route() {
        return Err(
            "Happ уже использует туннель happ-xray. Отключите VPN в Happ и повторите подключение."
                .into(),
        );
    }
    let data: V = serde_json::from_slice(&crypt(
        fs::read(file()).map_err(|_| "Нет сохранённого профиля")?,
        false,
    )?)
    .map_err(|_| "Ошибка профиля")?;
    if data["mode"] != "tun"
        || &data["profiles"][data["index"].as_u64().ok_or("Выберите сервер")? as usize]["out"]
            != expected
    {
        return Err("Профиль изменён. Выберите сервер заново".into());
    }
    let l = TcpListener::bind("127.0.0.1:0").map_err(|_| "Нет локального сокета")?;
    let nonce = unique();
    let args = format!("--tun {} {}", l.local_addr().unwrap().port(), nonce);
    let rc = unsafe {
        ShellExecuteW(
            0,
            wide("runas").as_ptr(),
            wide(std::env::current_exe().unwrap()).as_ptr(),
            wide(args).as_ptr(),
            std::ptr::null(),
            0,
        )
    };
    if rc <= 32 {
        return Err("Windows не разрешила запуск TUN".into());
    }
    l.set_nonblocking(true).unwrap();
    let at = Instant::now();
    while at.elapsed().as_secs() < 15 {
        if let Ok((mut s, _)) = l.accept() {
            if !tun_handshake(&mut s, nonce.as_bytes())? {
                continue;
            }
            return Ok(Session::Tun(s));
        }
        thread::sleep(Duration::from_millis(40));
    }
    Err("Нет ответа от службы TUN".into())
}
pub fn helper() -> R<()> {
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() != 4 || args[3].len() != 32 {
        return Err("Неверный запуск".into());
    }
    let mut s = TcpStream::connect(("127.0.0.1", args[2].parse::<u16>().map_err(|_| "port")?))
        .map_err(|_| "socket")?;
    s.write_all(args[3].as_bytes()).map_err(|_| "ipc")?;
    let launch = (|| -> R<Engine> {
        let data: V = serde_json::from_slice(&crypt(
            fs::read(file()).map_err(|_| "Не удалось прочитать профили")?,
            false,
        )?)
        .map_err(|_| "Профиль повреждён")?;
        if data["mode"] != "tun" {
            return Err("Выберите режим TUN".into());
        }
        let profile =
            &data["profiles"][data["index"].as_u64().ok_or("Выберите сервер")? as usize]["out"];
        start_core(profile, true, false)
    })();
    let mut e = match launch {
        Ok(e) => e,
        Err(err) => {
            let _ = s.write_all(&[0]);
            let _ = s.write_all(err.as_bytes());
            return Err(err);
        }
    };
    s.write_all(&[1]).map_err(|_| "ipc")?;
    s.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    while e.child.try_wait().ok().flatten().is_none() {
        match s.read(&mut [0]) {
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue
            }
            _ => break,
        }
    }
    drop(e);
    Ok(())
}
#[test]
fn check_tun() {
    for p in [
        json!({"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":19876}]}}),
        json!({"protocol":"vless","settings":{"vnext":[{"address":"192.0.2.1","port":443,"users":[{"id":"81dcb061-303a-40c3-8f20-004694dabe06","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.org"}}}),
    ] {
        start_core(&p, true, true).unwrap();
    }
}
#[cfg(test)]
#[test]
fn validate_wintun_library() {
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(path: *const u16, file: usize, flags: u32) -> usize;
        fn GetProcAddress(module: usize, name: *const u8) -> usize;
        fn FreeLibrary(module: usize) -> i32;
    }
    let files = Bundle::new().unwrap();
    let path = wide(files.dir.join("wintun.dll"));
    unsafe {
        let h = LoadLibraryExW(path.as_ptr(), 0, 0x800);
        assert_ne!(h, 0);
        for api in [
            "WintunCreateAdapter",
            "WintunStartSession",
            "WintunCloseAdapter",
            "WintunEndSession",
        ] {
            assert_ne!(GetProcAddress(h, format!("{api}\0").as_ptr()), 0);
        }
        FreeLibrary(h);
    }
}
#[test]
fn startup_errors_are_sanitized() {
    for s in [
        "unable to set DNS",
        "WintunCreateAdapter failed",
        "unable to set routes",
        "failed to load config",
        "Access is denied",
    ] {
        let text = diagnosis(&format!("{s}: secret-value")).unwrap();
        assert!(!text.contains("secret-value"));
    }
    assert!(diagnosis("Xray started").is_none());
}
#[test]
fn invalid_transport_is_rejected() {
    let p = json!({"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":19876}]},"streamSettings":{"network":"no-such-transport"}});
    let err = start_core(&p, true, true).err().unwrap();
    assert!(err.contains("профиля"), "{err}");
}

#[test]
fn delayed_tun_reply() {
    for success in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.write_all(&[7; 32]).unwrap();
        let (mut s, _) = listener.accept().unwrap();
        let worker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            client.write_all(&[success as u8]).unwrap();
            if !success {
                thread::sleep(Duration::from_millis(60));
                client.write_all("Ошибка DNS".as_bytes()).unwrap();
            } else {
                let _ = client.read(&mut [0]);
            }
        });
        let result = tun_handshake(&mut s, &[7; 32]);
        if success {
            assert_eq!(result, Ok(true));
            assert!(!Session::Tun(s).ended());
        } else {
            assert_eq!(result, Err("Ошибка DNS".into()));
        }
        worker.join().unwrap();
    }
}

