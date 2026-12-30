use crate::error::{Budget, InspectError};
use std::io::{self, Read, Seek, SeekFrom};

/// Positioned reads inside a declared length, with every seek and read call counted.
pub(crate) struct Source<'a, R> {
    inner: &'a mut R,
    length: u64,
    operations_left: u64,
}

impl<'a, R: Read + Seek> Source<'a, R> {
    pub(crate) fn new(inner: &'a mut R, length: u64, max_operations: u64) -> Self {
        Self {
            inner,
            length,
            operations_left: max_operations,
        }
    }

    fn spend(&mut self) -> Result<(), InspectError> {
        self.operations_left = self
            .operations_left
            .checked_sub(1)
            .ok_or(InspectError::BudgetExceeded(Budget::IoOperations))?;
        Ok(())
    }

    /// Fills `buffer` completely or fails; a source shorter than declared is an I/O failure.
    pub(crate) fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), InspectError> {
        const SHORT: InspectError = InspectError::Io(io::ErrorKind::UnexpectedEof);
        let end = u64::try_from(buffer.len())
            .ok()
            .and_then(|size| offset.checked_add(size));
        if end.is_none_or(|end| end > self.length) {
            return Err(SHORT);
        }
        self.spend()?;
        self.inner
            .seek(SeekFrom::Start(offset))
            .map_err(|error| InspectError::Io(error.kind()))?;
        let mut remaining = buffer;
        while !remaining.is_empty() {
            self.spend()?;
            match self.inner.read(remaining) {
                Ok(0) => return Err(SHORT),
                Ok(count) => remaining = remaining.get_mut(count..).ok_or(SHORT)?,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(InspectError::Io(error.kind())),
            }
        }
        Ok(())
    }

    /// Reads `size` bytes; the caller has already compared `size` with its budget.
    pub(crate) fn read_vec(&mut self, offset: u64, size: u64) -> Result<Vec<u8>, InspectError> {
        const NO_MEMORY: InspectError = InspectError::Io(io::ErrorKind::OutOfMemory);
        let size = usize::try_from(size).map_err(|_| NO_MEMORY)?;
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(size).map_err(|_| NO_MEMORY)?;
        buffer.resize(size, 0);
        self.read_at(offset, &mut buffer)?;
        Ok(buffer)
    }
}

pub(crate) fn array_at<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..)?.first_chunk::<N>().copied()
}

pub(crate) fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    array_at(bytes, offset).map(u16::from_le_bytes)
}

pub(crate) fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    array_at(bytes, offset).map(u32::from_le_bytes)
}

pub(crate) fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    array_at(bytes, offset).map(u64::from_le_bytes)
}
