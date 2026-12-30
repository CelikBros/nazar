use std::io;
use thiserror::Error;

/// Why a container could not be inspected. Never equivalent to "no gap found".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InspectError {
    #[error("damaged archive / hasarlı arşiv: {0}")]
    Damaged(Damage),
    #[error("inspection budget exceeded / denetim bütçesi aşıldı: {0}")]
    BudgetExceeded(Budget),
    #[error("I/O failure during inspection / denetim sırasında G/Ç hatası: {0}")]
    Io(io::ErrorKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Damage {
    #[error("end record missing / bitiş kaydı yok")]
    MissingEndRecord,
    #[error("end record cut short / bitiş kaydı yarım")]
    TruncatedEndRecord,
    #[error("ZIP64 end record missing or invalid / ZIP64 bitiş kaydı yok veya geçersiz")]
    InvalidZip64EndRecord,
    #[error("central directory outside the file / merkezi dizin dosyanın dışında")]
    CentralDirectoryOutOfBounds,
    #[error("central directory unreadable / merkezi dizin çözümlenemedi")]
    InvalidCentralDirectory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Budget {
    #[error("seek and read operations / konumlama ve okuma işlemleri")]
    IoOperations,
    #[error("central directory size / merkezi dizin boyutu")]
    CentralDirectoryBytes,
    #[error("entry count / girdi sayısı")]
    Entries,
    #[error("entry name length / girdi adı uzunluğu")]
    NameLength,
    #[error("extra field length / ek alan uzunluğu")]
    ExtraLength,
    #[error("entry comment length / girdi açıklaması uzunluğu")]
    EntryCommentLength,
    #[error("archive comment length / arşiv açıklaması uzunluğu")]
    ArchiveCommentLength,
}
