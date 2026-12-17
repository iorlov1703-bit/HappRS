#![windows_subsystem = "windows"]
use serde_json::{json, Value as V};
use std::{
    fs,
    io::Write,
    net::{TcpListener, TcpStream, ToSocketAddrs},
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    window::WindowBuilder,
};
use winreg::{enums::*, RegKey};
type R<T> = Result<T, String>;
mod engine;
use engine::Session as Run;
const HIDE: u32 = 0x08000000;
#[repr(C)]
struct Blob {
    len: u32,
    data: *mut u8,
}
#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        a: *mut Blob,
        b: usize,
        c: usize,
        d: usize,
        e: usize,
        f: u32,
        g: *mut Blob,
    ) -> i32;
    fn CryptUnprotectData(
        a: *mut Blob,
        b: usize,
        c: usize,
        d: usize,
        e: usize,
        f: u32,
        g: *mut Blob,
    ) -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(h: *mut u8) -> usize;
}
#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(h: usize, opt: u32, v: usize, len: u32) -> i32;
}
fn crypt(mut data: Vec<u8>, save: bool) -> R<Vec<u8>> {
    unsafe {
        let mut src = Blob {
            len: data.len() as _,
            data: data.as_mut_ptr(),
        };
        let mut dest = Blob {
            len: 0,
            data: std::ptr::null_mut(),
        };
        let f = if save {
            CryptProtectData
        } else {
            CryptUnprotectData
        };
        if f(&mut src, 0, 0, 0, 0, 1, &mut dest) == 0 {
            return Err("Ошибка защиты данных Windows".into());
        }
        let bytes = std::slice::from_raw_parts(dest.data, dest.len as usize).to_vec();
        LocalFree(dest.data);
        Ok(bytes)
    }
}
fn file() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join("HappRS")
        .join("profiles.dat")
}
fn subscription(text: &str) -> R<String> {
    let u = url::Url::parse(text).map_err(|_| "Проверьте ссылку")?;
    if u.scheme() != "https" {
        return Err("Нужна HTTPS-ссылка".into());
    }
    let mut cmd = Command::new(r"C:\Windows\System32\curl.exe");
    let mut child = cmd
        .creation_flags(HIDE)
        .args([
            "-q",
            "--proto",
            "=https",
            "-gfsSL",
            "--max-time",
            "15",
            "--max-filesize",
            "4194304",
            "-A",
            "HappRS/0.2",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "Нет curl.exe")?;
    writeln!(
        child.stdin.take().unwrap(),
        "url = \"{}\"",
        u.as_str().replace('"', "%22").replace('\\', "%5C")
    )
    .map_err(|_| "Ошибка URL")?;
    let out = child.wait_with_output().map_err(|_| "Ошибка сети")?;
    if !out.status.success() {
        return Err("Не удалось загрузить подписку".into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
fn reg() -> std::io::Result<RegKey> {
    RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        KEY_READ | KEY_WRITE,
    )
}
fn notify() {
    unsafe {
        InternetSetOptionW(0, 39, 0, 0);
        InternetSetOptionW(0, 37, 0, 0);
    }
}
const ADDR: &str = "127.0.0.1:17891";
fn reset() {
    if let Ok(r) = reg() {
        if r.get_value::<String, _>("ProxyServer").unwrap_or_default() == ADDR
            && r.get_value::<u32, _>("ProxyEnable").ok() == Some(1u32)
        {
            let _ = r.set_value("ProxyEnable", &0u32);
            let _ = r.delete_value("ProxyServer");
            notify()
        }
    }
}
fn launch(profile: &V, sys: bool) -> R<Run> {
    let addr = ADDR.parse::<std::net::SocketAddr>().unwrap();
    drop(TcpListener::bind(addr).map_err(|_| "Порт 17891 уже занят")?);
    let mut run = engine::proxy(profile)?;
    if TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok() {
        if sys {
            let r = reg().map_err(|_| "Нет доступа к настройкам Windows")?;
            if r.get_value::<u32, _>("ProxyEnable").unwrap_or(0) != 0
                || r.get_raw_value("ProxyServer").is_ok()
                || r.get_raw_value("AutoConfigURL").is_ok()
            {
                return Err(
                    "В Windows уже есть настройки прокси. Выберите локальный режим.".into(),
                );
            }
            r.set_value("ProxyServer", &ADDR)
                .map_err(|_| "Ошибка прокси")?;
            if r.set_value("ProxyEnable", &1u32).is_err() {
                let _ = r.delete_value("ProxyServer");
                return Err("Ошибка Windows".into());
            }
            if let Run::Local(_, ref mut flag) = run {
                *flag = true;
            }
            notify()
        }
        return Ok(run);
    }
    Err("Xray отклонил профиль или не запустился".into())
}
fn ping(s: &str) -> R<u128> {
    let dest = s
        .to_socket_addrs()
        .map_err(|_| "Ошибка DNS")?
        .next()
        .ok_or("Нет адреса")?;
    let t = Instant::now();
    TcpStream::connect_timeout(&dest, Duration::from_secs(4)).map_err(|_| "Сервер недоступен")?;
    Ok(t.elapsed().as_millis())
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--tun") {
        let _ = engine::helper();
        return;
    }
    let ev = EventLoopBuilder::<V>::with_user_event().build();
    let tx = ev.create_proxy();
    let mut run: Option<Run> = None;
    let w = WindowBuilder::new()
        .with_title("Happ RS")
        .with_window_icon(
            tao::window::Icon::from_rgba(include_bytes!("icon.rgba").to_vec(), 256, 256).ok(),
        )
        .with_inner_size(LogicalSize::new(1000., 650.))
        .with_min_inner_size(LogicalSize::new(800., 520.))
        .build(&ev)
        .unwrap();
    let first = std::cell::Cell::new(true);
    let mut ctx = wry::WebContext::new(Some(file().parent().unwrap().join("WebView")));
    let v = wry::WebViewBuilder::new_with_web_context(&mut ctx)
        .with_html(include_str!("ui.html"))
        .with_navigation_handler(move |s| {
            s == "about:blank" || (s.starts_with("data:text/html") && first.replace(false))
        })
        .with_ipc_handler(move |req| {
            if let Ok(m) = serde_json::from_str(req.body()) {
                let _ = tx.send_event(m);
            }
        })
        .build(&w)
        .unwrap();
    let worker = ev.create_proxy();
    let (result_tx, result_rx) = std::sync::mpsc::channel::<R<Run>>();
    let mut starting = false;
    let reply = move |m: V| {
        let _ = v.evaluate_script(&format!("receive({})", m));
    };
    ev.run(move |e, _target, cf| {
        let _ = (&w, &ctx);
        *cf = ControlFlow::WaitUntil(Instant::now() + Duration::from_secs(1));
        match e {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if starting {
                    reply(json!(["notice", "Дождитесь окончания запуска"]))
                } else {
                    drop(run.take());
                    *cf = ControlFlow::Exit
                }
            }
            Event::UserEvent(m) => {
                let result = (|| -> R<()> {
                    match m[0].as_str().unwrap_or("") {
                        "load" => {
                            let data = if file().exists() {
                                serde_json::from_slice(&crypt(
                                    fs::read(file()).map_err(|_| "Ошибка чтения")?,
                                    false,
                                )?)
                                .map_err(|_| "Ошибка профиля")?
                            } else {
                                V::Null
                            };
                            reply(json!(["load", data]))
                        }
                        "save" => {
                            fs::create_dir_all(file().parent().unwrap())
                                .map_err(|_| "Нет папки")?;
                            let tmp = file().with_extension("tmp");
                            fs::write(&tmp, crypt(m[1].to_string().into_bytes(), true)?)
                                .and_then(|_| fs::rename(tmp, file()))
                                .map_err(|_| "Не удалось сохранить")?
                        }
                        "start" => {
                            if run.is_none() && !starting {
                                starting = true;
                                let p = worker.clone();
                                let tx = result_tx.clone();
                                thread::spawn(move || {
                                    let res = if m[2] == "tun" {
                                        engine::elevated(&m[1])
                                    } else {
                                        launch(&m[1], m[2] == "system")
                                    };
                                    let _ = tx.send(res);
                                    let _ = p.send_event(json!(["started"]));
                                });
                            }
                        }
                        "started" => {
                            if let Ok(r) = result_rx.try_recv() {
                                starting = false;
                                run = Some(r?);
                                reply(json!(["active", true]))
                            }
                        }
                        "stop" => {
                            drop(run.take());
                            reply(json!(["active", false]))
                        }
                        "ping" | "sub" => {
                            let p = worker.clone();
                            thread::spawn(move || {
                                let s = m[1].as_str().unwrap_or("");
                                let res = if m[0] == "ping" {
                                    ping(s).map(|ms| json!(["ping", ms, s]))
                                } else {
                                    subscription(s).map(|r| json!(["sub", r]))
                                };
                                let _ = p.send_event(json!([
                                    "reply",
                                    res.unwrap_or_else(|e| json!(["err", e]))
                                ]));
                            });
                        }
                        "reply" => reply(m[1].clone()),
                        _ => (),
                    };
                    Ok(())
                })();
                if let Err(err) = result {
                    reply(json!(["err", err]))
                }
            }
            _ => {
                if run.as_mut().is_some_and(|r| r.ended()) {
                    drop(run.take());
                    reply(json!(["active", false]));
                    reply(json!(["err", "Xray остановлен"]))
                }
            }
        }
    })
}
#[cfg(test)]
static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[test]
fn local() {
    let _guard = TEST_LOCK.lock().unwrap();
    assert_eq!(
        crypt(crypt(vec![1, 2], true).unwrap(), false).unwrap(),
        vec![1, 2]
    );
    let r = launch(
        &json!({"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":19876}]}}),
        false,
    )
    .unwrap();
    assert!(ping(ADDR).is_ok());
    drop(r);
}
#[test]
fn http_relay() {
    let _guard = TEST_LOCK.lock().unwrap();
    use std::io::Read;
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = server.local_addr().unwrap().port();
    let mut core = engine::proxy(
        &json!({"protocol":"http","settings":{"servers":[{"address":"127.0.0.1","port":p}]}}),
    )
    .unwrap();
    let test = thread::spawn(move || {
        let (mut client, _) = server.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut buf = [0; 8192];
        let mut got = 0;
        while !buf[..got].ends_with(b"\r\n\r\n") {
            client.read_exact(&mut buf[got..got + 1]).unwrap();
            got += 1;
        }
        assert!(String::from_utf8_lossy(&buf[..got]).starts_with("CONNECT "));
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        let mut bytes = [0; 4];
        client.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"ping");
        client.write_all(b"pong").unwrap();
    });
    let mut c = TcpStream::connect(ADDR).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    c.write_all(b"CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\n\r\n")
        .unwrap();
    let mut resp = vec![];
    while !resp.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        c.read_exact(&mut b).unwrap();
        resp.push(b[0]);
    }
    c.write_all(b"ping").unwrap();
    let mut b = [0; 4];
    c.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"pong");
    test.join().unwrap();
    assert!(!core.ended());
    drop(core);
    assert!(TcpListener::bind(ADDR).is_ok());
}
