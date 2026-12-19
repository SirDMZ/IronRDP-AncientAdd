//! Glyph cache for ClearCodec ([\[MS-RDPEGFX\] 3.3.1.9] "Decompressor Glyph Storage").
//!
//! A ClearCodec bitmap stored with FLAG_GLYPH_INDEX is kept in one of 4,000 slots.
//! On a cache hit (FLAG_GLYPH_HIT), the previously cached pixel data is reused without retransmission.
//!
//! [\[MS-RDPEGFX\] 3.3.1.9]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegfx/6237f3c0-447c-464e-8af6-746097d1615e

/// Maximum number of glyph cache entries.
pub const GLYPH_CACHE_SIZE: usize = 4_000;

/// Bytes of glyph pixels a [`GlyphCache::new`] cache holds at most.
///
/// Without a budget, 4,000 slots of up to 1024 x 1024 BGRA pixels would let a server pin about 16 GiB.
pub const GLYPH_CACHE_BUDGET: usize = 256 * 1024 * 1024;

/// A cached glyph entry: BGRA pixel data with dimensions.
#[derive(Debug, Clone)]
pub struct GlyphEntry {
    pub width: u16,
    pub height: u16,
    /// BGRA pixel data (4 bytes per pixel).
    pub pixels: Vec<u8>,
}

/// Glyph cache for ClearCodec bitmap deduplication.
pub struct GlyphCache {
    entries: Vec<Option<GlyphEntry>>,
    budget: usize,
    /// INVARIANT: the total length of the pixel buffers in `entries`, at most `budget`.
    used: usize,
}

impl GlyphCache {
    /// Create a cache that holds at most [`GLYPH_CACHE_BUDGET`] bytes of glyph pixels.
    pub fn new() -> Self {
        Self::with_budget(GLYPH_CACHE_BUDGET)
    }

    /// Create a cache that holds at most `budget` bytes of glyph pixels.
    pub fn with_budget(budget: usize) -> Self {
        let mut entries = Vec::with_capacity(GLYPH_CACHE_SIZE);
        entries.resize_with(GLYPH_CACHE_SIZE, || None);
        Self {
            entries,
            budget,
            used: 0,
        }
    }

    /// Look up a glyph by its cache index.
    pub fn get(&self, index: u16) -> Option<&GlyphEntry> {
        self.entries.get(usize::from(index)).and_then(|slot| slot.as_ref())
    }

    /// Store a glyph at the given index, replacing the glyph there.
    ///
    /// Returns `true` if the index was valid and the entry was stored.
    /// When storing would exceed the budget, the slot is left empty, so a later hit fails rather than finding the glyph the slot held before.
    pub fn store(&mut self, index: u16, entry: GlyphEntry) -> bool {
        let idx = usize::from(index);
        if GLYPH_CACHE_SIZE <= idx {
            return false;
        }

        self.remove(index);
        if self.budget - self.used < entry.pixels.len() {
            return false;
        }
        self.used += entry.pixels.len();
        self.entries[idx] = Some(entry);
        true
    }

    /// Empty the slot at the given index.
    pub fn remove(&mut self, index: u16) {
        if let Some(entry) = self.entries.get_mut(usize::from(index)).and_then(Option::take) {
            self.used -= entry.pixels.len();
        }
    }

    /// Reset the entire glyph cache, removing all entries.
    pub fn reset(&mut self) {
        for slot in &mut self.entries {
            *slot = None;
        }
        self.used = 0;
    }
}

impl Default for GlyphCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_and_retrieve() {
        let mut cache = GlyphCache::new();
        let entry = GlyphEntry {
            width: 8,
            height: 16,
            pixels: vec![0xFF; 8 * 16 * 4],
        };
        assert!(cache.store(42, entry));
        let retrieved = cache.get(42).unwrap();
        assert_eq!(retrieved.width, 8);
        assert_eq!(retrieved.height, 16);
    }

    #[test]
    fn get_empty_returns_none() {
        let cache = GlyphCache::new();
        assert!(cache.get(0).is_none());
        assert!(cache.get(3999).is_none());
    }

    #[test]
    fn reject_out_of_range() {
        let mut cache = GlyphCache::new();
        let entry = GlyphEntry {
            width: 1,
            height: 1,
            pixels: vec![0; 4],
        };
        assert!(!cache.store(4000, entry));
    }
}
