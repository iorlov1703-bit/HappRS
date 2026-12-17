fn main() {
    println!("cargo:rerun-if-changed=icon.ico");
    tauri_winres::WindowsResource::new()
        .set_icon("icon.ico")
        .set("FileDescription", "Happ RS")
        .set("ProductName", "Happ RS")
        .compile()
        .unwrap();
}
