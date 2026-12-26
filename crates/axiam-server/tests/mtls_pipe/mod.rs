//! A file that reads differently each time (CD-11).

/// A named pipe at `path` that gives each of its readers the next of `texts`:
/// a file that changes between two reads.
pub fn changing_file(path: &std::path::Path, texts: Vec<String>) {
    let made = std::process::Command::new("mkfifo").arg(path).status();
    assert!(made.expect("mkfifo").success());
    let path = path.to_path_buf();
    // Detached: it waits for ever for the readers that do not come.
    std::thread::spawn(move || {
        for text in texts {
            std::fs::write(&path, text).ok();
            // The reader is to see the end of this text before the next one.
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    });
}
