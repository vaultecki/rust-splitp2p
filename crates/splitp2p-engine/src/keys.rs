//! Key files (section 4.1): 32 raw bytes, readable only by the user.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use splitp2p_core::crypto::KeyPair;
use zeroize::Zeroizing;

use crate::Error;

pub(crate) const IDENTITY: &str = "identity.key";
pub(crate) const NETWORK: &str = "network.key";

type Seed = Zeroizing<[u8; 32]>;

fn load_seed(path: &Path) -> Result<Option<Seed>, Error> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    // One byte more than expected shows a file that is too long.
    let mut bytes = Zeroizing::new(Vec::with_capacity(33));
    file.take(33).read_to_end(&mut bytes)?;
    let seed = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| Error::BadKeyFile)?;
    Ok(Some(Zeroizing::new(seed)))
}

pub(crate) fn load(path: &Path) -> Result<Option<KeyPair>, Error> {
    Ok(load_seed(path)?.map(|seed| KeyPair::from_seed(*seed)))
}

/// Never replaces an existing file, not even a broken one.
pub(crate) fn load_or_create_seed(path: &Path) -> Result<Seed, Error> {
    if let Some(seed) = load_seed(path)? {
        return Ok(seed);
    }
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| Error::Internal)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(seed.as_ref())?;
            // It must be on the disk before a profile refers to it.
            file.sync_all()?;
            #[cfg(unix)]
            if let Some(dir) = path.parent() {
                File::open(dir)?.sync_all()?;
            }
            Ok(seed)
        }
        // Another process was faster.
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            load_seed(path)?.ok_or(Error::BadKeyFile)
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn load_or_create(path: &Path) -> Result<KeyPair, Error> {
    Ok(KeyPair::from_seed(*load_or_create_seed(path)?))
}
