//! Le programme doit démarrer sur un Windows neuf, sans rien installer d'autre.

#![cfg(windows)]

use std::fs;

/// Vrai si `program` contient `name`, sans tenir compte des majuscules.
fn mentions(program: &[u8], name: &str) -> bool {
    program
        .windows(name.len())
        .any(|part| part.eq_ignore_ascii_case(name.as_bytes()))
}

/// Ces DLL viennent de Visual C++, absent de certains PC : le programme ne s'ouvrirait
/// pas. `.cargo/config.toml` les intègre au programme.
#[test]
fn needs_no_visual_cpp_runtime() {
    let program = fs::read(env!("CARGO_BIN_EXE_cryptfile")).unwrap();
    // Témoin : les noms des DLL sont bien lisibles dans le programme.
    assert!(mentions(&program, "kernel32.dll"));
    for dll in ["vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll"] {
        assert!(!mentions(&program, dll), "le programme a besoin de {dll}");
    }
}
