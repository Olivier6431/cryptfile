//! Ce que devient un contenu en clair abandonné, ou un programme tué.

use super::*;

/// Un second nom permet de voir ce que devient le contenu après l'abandon.
#[test]
fn abandoned_clear_content_is_overwritten() {
    let tmp = TempDir::new().unwrap();
    let (out, seen) = (tmp.path().join("out"), tmp.path().join("temoin"));
    for vanishing in kinds() {
        for contents in [Contents::Clear, Contents::Encrypted] {
            let mut pending = written(&out, vanishing);
            pending.contents = contents;
            if vanishing {
                vanishing::publish(pending.file().unwrap(), &pending.temp, &seen).unwrap();
            } else {
                fs::hard_link(&pending.temp, &seen).unwrap();
            }
            drop(pending);
            let left = fs::read(&seen).unwrap();
            assert_eq!(left.len(), CONTENT.len());
            // Écraser un contenu chiffré ne servirait à rien.
            assert_eq!(left == CONTENT, contents == Contents::Encrypted);
            fs::remove_file(&seen).unwrap();
        }
    }
}

/// Un échec de renommage arrive après la fermeture du fichier.
#[test]
fn clear_content_is_overwritten_even_once_closed() {
    let tmp = TempDir::new().unwrap();
    let mut pending = written(&tmp.path().join("out"), false);
    pending.file = None;
    let mut reader = File::open(&pending.temp).unwrap();
    drop(pending);
    let mut left = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut left).unwrap();
    assert_ne!(left, CONTENT);
    drop(reader);
    assert_eq!(count(&tmp), 0);
}

#[test]
fn abandoned_folder_content_is_overwritten() {
    let tmp = TempDir::new().unwrap();
    for explicit in [true, false] {
        let dir = PendingDir::create(&tmp.path().join("out")).unwrap();
        fs::create_dir(dir.path().join("sous")).unwrap();
        let file = dir.path().join("sous").join("a");
        fs::write(&file, CONTENT).unwrap();
        let mut reader = File::open(&file).unwrap();
        if explicit {
            dir.discard().unwrap();
        } else {
            drop(dir);
        }
        let mut left = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut left).unwrap();
        assert_ne!(left, CONTENT);
    }
    assert_eq!(count(&tmp), 0);
}

const CHILD_FOLDER: &str = "CRYPTFILE_TEST_ENFANT";

/// Rôle du programme tué : écrit du contenu en clair, puis attend.
#[test]
fn child_of_the_sudden_stop_test() {
    let Some(folder) = std::env::var_os(CHILD_FOLDER) else {
        return;
    };
    let mut pending =
        PendingOutput::create(&Path::new(&folder).join("out"), Contents::Clear).unwrap();
    pending.file().unwrap().write_all(CONTENT).unwrap();
    pending.sync().unwrap();
    println!("pret");
    std::thread::sleep(Duration::from_secs(60));
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn killed_program_leaves_no_clear_file() {
    use std::io::{BufRead, BufReader};
    let tmp = TempDir::new().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["child_of_the_sudden_stop_test", "--nocapture"])
        .env(CHILD_FOLDER, tmp.path())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let ready = lines.map_while(Result::ok).any(|l| l.contains("pret"));
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(ready);
    assert_eq!(count(&tmp), 0);
}
