use rstest::rstest;

/// A 1x1 NSCodec stream at color loss level 1 without chroma subsampling or alpha, with the given planes.
fn one_pixel_stream(luma: &[u8], co: &[u8], cg: &[u8]) -> Vec<u8> {
    let mut stream = Vec::new();
    for plane in [luma, co, cg] {
        stream.extend_from_slice(&u32::try_from(plane.len()).unwrap().to_le_bytes());
    }
    stream.extend_from_slice(&0u32.to_le_bytes()); // AlphaPlaneByteCount
    stream.push(1); // ColorLossLevel
    stream.push(0); // ChromaSubsamplingLevel
    stream.extend_from_slice(&[0, 0]); // Reserved
    for plane in [luma, co, cg] {
        stream.extend_from_slice(plane);
    }
    stream
}

// oracle: reference FreeRDP/FreeRDP@113a36df:libfreerdp/codec/nsc.c (nsc_rle_decompress_data fills a plane whose byte count is 0 with 0xFF), with the colors from the MS-RDPEGDI §3.1.9.1.2 inverse transform (R = Y - Cg + Co, G = Y + Cg, B = Y - Cg - Co, Co and Cg signed)
#[rstest]
#[case::luma(&[], &[0x00], &[0x00], [0xFF, 0xFF, 0xFF, 0xFF])] // Y = 255, Co = Cg = 0
#[case::orange_chroma(&[0x80], &[], &[0x00], [129, 128, 127, 0xFF])] // Y = 128, Co = -1, Cg = 0
#[case::green_chroma(&[0x80], &[0x00], &[], [129, 127, 129, 0xFF])] // Y = 128, Co = 0, Cg = -1
#[case::both_chroma(&[0x80], &[], &[], [130, 127, 128, 0xFF])] // Y = 128, Co = Cg = -1
fn empty_plane_is_filled_with_0xff(
    #[case] luma: &[u8],
    #[case] co: &[u8],
    #[case] cg: &[u8],
    #[case] expected_bgra: [u8; 4],
) {
    let pixels = ironrdp_graphics::nscodec::decode(&one_pixel_stream(luma, co, cg), 1, 1).unwrap();

    assert_eq!(pixels, expected_bgra);
}
