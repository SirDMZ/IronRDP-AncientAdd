//! V-Bar caching for ClearCodec bands layer.
//!
//! The V-bar cache uses two ring buffers:
//! - **V-Bar Storage**: 32,768 full V-bars (complete column pixel data for a band height)
//! - **Short V-Bar Storage**: 16,384 short V-bars (only the non-background portion)
//!
//! Cache cursors advance linearly and wrap around, implementing LRU eviction
//! as specified in MS-RDPEGFX 3.3.8.1.
//!
//! The decoder reuses each slot's allocation on wrap when the next column fits.
//! This keeps ordinary short hits from allocating once per column in a warm cache.

use ironrdp_pdu::codecs::clearcodec::{SHORT_VBAR_CACHE_SIZE, VBAR_CACHE_SIZE};

use super::BGR_BYTES;

// VBAR_CACHE_SIZE (32,768) and SHORT_VBAR_CACHE_SIZE (16,384) as u16 for cursor wrapping.
const VBAR_WRAP: u16 = 32_768;
const SHORT_VBAR_WRAP: u16 = 16_384;

/// A full V-bar: column of BGR pixels for the full band height.
#[derive(Debug, Clone)]
pub struct FullVBar {
    /// BGR pixel data, length = band_height * 3.
    pub pixels: Vec<u8>,
}

/// A short V-bar: only the non-background pixels within a column.
#[derive(Debug, Clone)]
pub struct ShortVBar {
    /// First row at insertion, used by [`VBarCache::reconstruct_full_vbar`].
    /// A later wire reference supplies its own starting row.
    pub y_on: u8,
    /// Number of pixel rows with color data.
    pub pixel_count: u8,
    /// BGR pixel data, length = pixel_count * 3.
    pub pixels: Vec<u8>,
}

/// Combined V-bar cache state.
pub struct VBarCache {
    /// Full V-bar storage (32,768 entries, ring buffer).
    vbar_storage: Vec<Option<FullVBar>>,
    /// Short V-bar storage (16,384 entries, ring buffer).
    short_vbar_storage: Vec<Option<ShortVBar>>,
    /// Current write cursor for V-bar storage (wraps at 32767).
    vbar_cursor: u16,
    /// Current write cursor for short V-bar storage (wraps at 16383).
    short_vbar_cursor: u16,
}

impl VBarCache {
    pub fn new() -> Self {
        let mut vbar_storage = Vec::with_capacity(VBAR_CACHE_SIZE);
        vbar_storage.resize_with(VBAR_CACHE_SIZE, || None);

        let mut short_vbar_storage = Vec::with_capacity(SHORT_VBAR_CACHE_SIZE);
        short_vbar_storage.resize_with(SHORT_VBAR_CACHE_SIZE, || None);

        Self {
            vbar_storage,
            short_vbar_storage,
            vbar_cursor: 0,
            short_vbar_cursor: 0,
        }
    }

    /// Reset both caches (when FLAG_CACHE_RESET is received).
    pub fn reset(&mut self) {
        self.vbar_cursor = 0;
        self.short_vbar_cursor = 0;
        // Per spec, only cursors reset. Existing entries become stale
        // but the cursor reset means new entries overwrite from index 0.
    }

    /// Get a full V-bar from cache by index.
    pub fn get_vbar(&self, index: u16) -> Option<&FullVBar> {
        self.vbar_storage.get(usize::from(index)).and_then(|slot| slot.as_ref())
    }

    /// Get a short V-bar from cache by index.
    pub fn get_short_vbar(&self, index: u16) -> Option<&ShortVBar> {
        self.short_vbar_storage
            .get(usize::from(index))
            .and_then(|slot| slot.as_ref())
    }

    /// Store a short V-bar and return its cache index.
    pub fn store_short_vbar(&mut self, short_vbar: ShortVBar) -> u16 {
        let index = self.short_vbar_cursor;
        self.short_vbar_storage[usize::from(index)] = Some(short_vbar);
        self.short_vbar_cursor = (index + 1) % SHORT_VBAR_WRAP;
        index
    }

    /// Store a full V-bar and return its cache index.
    pub fn store_vbar(&mut self, vbar: FullVBar) -> u16 {
        let index = self.vbar_cursor;
        self.vbar_storage[usize::from(index)] = Some(vbar);
        self.vbar_cursor = (index + 1) % VBAR_WRAP;
        index
    }

    /// A full hit uses the height of its current band.
    /// Preserve the tail across shorter hits and zero-fill any rows beyond the stored column.
    ///
    /// INVARIANT: finish reading the borrowed rows before growing or reusing the cache slot.
    pub(super) fn full_column(&mut self, index: u16, height: u16) -> Option<&[u8]> {
        let pixels = &mut self.vbar_storage.get_mut(usize::from(index))?.as_mut()?.pixels;
        let bytes = usize::from(height) * BGR_BYTES;
        if pixels.len() < bytes {
            pixels.resize(bytes, 0);
        }
        Some(&pixels[..bytes])
    }

    /// Reuse the evicted short column's allocation when the ring wraps.
    pub(super) fn store_short_column(&mut self, y_on: u8, pixel_count: u8, data: &[u8]) -> u16 {
        let index = self.short_vbar_cursor;
        let slot = self.short_vbar_storage[usize::from(index)].get_or_insert_with(|| ShortVBar {
            y_on: 0,
            pixel_count: 0,
            pixels: Vec::new(),
        });
        slot.y_on = y_on;
        slot.pixel_count = pixel_count;
        slot.pixels.clear();
        slot.pixels.extend_from_slice(data);
        self.short_vbar_cursor = (index + 1) % SHORT_VBAR_WRAP;
        index
    }

    /// Store a short reference, clamped to the band, directly into the next full slot.
    ///
    /// INVARIANT: finish reading the borrowed rows before growing or reusing the cache slot.
    pub(super) fn expand_short_column(&mut self, index: u16, y_on: u8, height: u16, background: [u8; 3]) -> &[u8] {
        let short = self.short_vbar_storage.get(usize::from(index)).and_then(Option::as_ref);
        let slot =
            self.vbar_storage[usize::from(self.vbar_cursor)].get_or_insert_with(|| FullVBar { pixels: Vec::new() });
        let pixels = &mut slot.pixels;
        let column_len = usize::from(height) * BGR_BYTES;
        pixels.resize(column_len, 0);
        // A fresh `y_on` can push the cached run past the band, so both are clamped to the column.
        let start = (usize::from(y_on) * BGR_BYTES).min(column_len);
        let data = short.map_or(&[][..], |bar| bar.pixels.as_slice());
        let data = &data[..data.len().min(column_len - start)];
        let end = start + data.len();
        for pixel in pixels[..start].chunks_exact_mut(BGR_BYTES) {
            pixel.copy_from_slice(&background);
        }
        pixels[start..end].copy_from_slice(data);
        for pixel in pixels[end..].chunks_exact_mut(BGR_BYTES) {
            pixel.copy_from_slice(&background);
        }
        self.vbar_cursor = (self.vbar_cursor + 1) % VBAR_WRAP;
        pixels
    }

    /// Reconstruct a full V-bar from a short V-bar and background color.
    ///
    /// The full V-bar is exactly `band_height` rows:
    /// - Background color above `y_on`
    /// - Short V-bar pixel data from `y_on`
    /// - Background color filling the remainder of the band
    ///
    /// Everything is clamped to `band_height` (matching FreeRDP's `clear.c`). A
    /// SHORT_VBAR_CACHE_HIT supplies a fresh, unvalidated `y_on` paired with a
    /// *cached* short-pixel run, so `y_on + pixel_count` can exceed the current band
    /// height. Without the clamp the reconstructed column is too tall: its blit
    /// writes past the band into the rows below (same column), and the oversized
    /// column poisons the full-V-bar cache for later hits. The clamp guarantees the
    /// column is exactly `band_height` rows in every case.
    pub fn reconstruct_full_vbar(
        short_vbar: &ShortVBar,
        band_height: u16,
        bg_blue: u8,
        bg_green: u8,
        bg_red: u8,
    ) -> FullVBar {
        let height = usize::from(band_height);
        let y_on = usize::from(short_vbar.y_on).min(height);
        let avail = height - y_on;
        let short_rows = usize::from(short_vbar.pixel_count)
            .min(avail)
            .min(short_vbar.pixels.len() / 3);
        let mut pixels = Vec::with_capacity(height * 3);

        // Background above y_on.
        for _ in 0..y_on {
            pixels.push(bg_blue);
            pixels.push(bg_green);
            pixels.push(bg_red);
        }

        // Short V-bar pixel data (BGR), clamped so it cannot overflow the band.
        pixels.extend_from_slice(&short_vbar.pixels[..short_rows * 3]);

        // Background below, filling the remainder of the band exactly.
        for _ in (y_on + short_rows)..height {
            pixels.push(bg_blue);
            pixels.push(bg_green);
            pixels.push(bg_red);
        }

        FullVBar { pixels }
    }
}

impl Default for VBarCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_and_retrieve_vbar() {
        let mut cache = VBarCache::new();
        let vbar = FullVBar {
            pixels: vec![0xFF, 0x00, 0x00],
        };
        let idx = cache.store_vbar(vbar);
        assert_eq!(idx, 0);
        let retrieved = cache.get_vbar(0).unwrap();
        assert_eq!(retrieved.pixels, vec![0xFF, 0x00, 0x00]);
    }

    // oracle: mutant discarding a ring slot's allocation before storing a shorter column.
    #[test]
    fn wrapped_slots_reuse_the_space_reserved_for_taller_columns() {
        let mut cache = VBarCache::new();
        let slot = cache.store_short_column(0, 32, &[1; 96]);
        cache.expand_short_column(slot, 0, 32, [0; 3]);
        let short_capacity = cache.get_short_vbar(slot).unwrap().pixels.capacity();
        let full_capacity = cache.get_vbar(0).unwrap().pixels.capacity();

        for _ in 1..SHORT_VBAR_WRAP {
            cache.store_short_column(0, 0, &[]);
        }
        for _ in 1..VBAR_WRAP {
            cache.expand_short_column(1, 0, 1, [0; 3]);
        }
        assert_eq!(cache.store_short_column(0, 1, &[2, 3, 4]), slot);
        assert_eq!(cache.expand_short_column(slot, 0, 1, [0; 3]), [2, 3, 4]);
        assert!(cache.get_short_vbar(slot).unwrap().pixels.capacity() >= short_capacity);
        assert!(cache.get_vbar(0).unwrap().pixels.capacity() >= full_capacity);
    }

    #[test]
    fn cursor_wraps() {
        let mut cache = VBarCache::new();
        // Store VBAR_CACHE_SIZE entries, cursor should wrap to 0
        for i in 0..VBAR_CACHE_SIZE {
            let idx = cache.store_vbar(FullVBar {
                pixels: vec![u8::try_from(i & 0xFF).unwrap()],
            });
            assert_eq!(idx, u16::try_from(i).unwrap());
        }
        // Next store should be at index 0 (wrapped)
        let idx = cache.store_vbar(FullVBar { pixels: vec![0xAA] });
        assert_eq!(idx, 0);
    }

    #[test]
    fn reconstruct_full_vbar() {
        let short = ShortVBar {
            y_on: 1,
            pixel_count: 2,
            pixels: vec![0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00], // 2 pixels BGR
        };
        let full = VBarCache::reconstruct_full_vbar(&short, 4, 0xAA, 0xBB, 0xCC);
        // Height=4: 1 bg row, 2 data rows, 1 bg row
        assert_eq!(full.pixels.len(), 12); // 4 * 3
        // Row 0: background
        assert_eq!(&full.pixels[0..3], &[0xAA, 0xBB, 0xCC]);
        // Row 1-2: pixel data
        assert_eq!(&full.pixels[3..9], &[0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00]);
        // Row 3: background
        assert_eq!(&full.pixels[9..12], &[0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn reconstruct_full_vbar_clamps_to_band_height() {
        // A SHORT_VBAR_CACHE_HIT pairs a fresh y_on with a cached short-pixel run,
        // so y_on + pixel_count can exceed the band height. The reconstructed column
        // must stay exactly band_height rows rather than overflow into the band below.
        let short = ShortVBar {
            y_on: 3,
            pixel_count: 4, // wants rows 3..7, but the band is only 5 tall
            pixels: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC],
        };
        let full = VBarCache::reconstruct_full_vbar(&short, 5, 0x01, 0x02, 0x03);
        assert_eq!(full.pixels.len(), 5 * 3, "column must be exactly band_height rows");
        // Rows 0-2: background (y_on = 3).
        assert_eq!(
            &full.pixels[0..9],
            &[0x01, 0x02, 0x03, 0x01, 0x02, 0x03, 0x01, 0x02, 0x03]
        );
        // Rows 3-4: only the first 2 short pixels fit (band_height - y_on = 2).
        assert_eq!(&full.pixels[9..15], &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    }

    #[test]
    fn reset_resets_cursors() {
        let mut cache = VBarCache::new();
        cache.store_vbar(FullVBar { pixels: vec![0x01] });
        cache.store_short_vbar(ShortVBar {
            y_on: 0,
            pixel_count: 0,
            pixels: vec![],
        });
        assert_eq!(cache.vbar_cursor, 1);
        assert_eq!(cache.short_vbar_cursor, 1);
        cache.reset();
        assert_eq!(cache.vbar_cursor, 0);
        assert_eq!(cache.short_vbar_cursor, 0);
    }
}
