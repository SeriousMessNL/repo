//! Sandboxed workspace VFS.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

pub struct WorkspaceFs {
    root: PathBuf,
}

impl WorkspaceFs {
    pub fn new(root: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn resolve(&self, rel: &str) -> io::Result<PathBuf> {
        let mut out = self.root.clone();
        for comp in Path::new(rel).components() {
            match comp {
                Component::Normal(part) => out.push(part),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "path escapes workspace",
                    ));
                }
            }
        }
        Ok(out)
    }

    pub fn read_file(&self, rel: &str) -> io::Result<Vec<u8>> {
        fs::read(self.resolve(rel)?)
    }

    pub fn write_file(&self, rel: &str, data: &[u8]) -> io::Result<()> {
        let target = self.resolve(rel)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(target, data)
    }

    pub fn append_file(&self, rel: &str, data: &[u8]) -> io::Result<()> {
        let target = self.resolve(rel)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = OpenOptions::new().create(true).append(true).open(target)?;
        f.write_all(data)
    }
}
