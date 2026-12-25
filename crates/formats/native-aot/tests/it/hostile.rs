//! Damaged images: the fixture with bytes of what the runtime reads changed,
//! read through every reader. Any result is fine but a panic (or a hang).

use turbonop_image::{AnyImage, ImageView};
use turbonop_native_aot::NativeAot;

/// xorshift64*: deterministic, so a failure reproduces.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let next = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        usize::try_from(next % n as u64).unwrap()
    }
}

#[test]
fn damaged_images() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/clr/aot/Ahead.exe"
    );
    let good = std::fs::read(path).unwrap();
    let image = AnyImage::parse(&good).unwrap();
    let program = NativeAot::find(&image).unwrap();
    let header = program.header();
    let place = |address: u64, size: u64| {
        let at = usize::try_from(image.address_to_offset(address)?).ok()?;
        Some(at..at + usize::try_from(size).ok()?)
    };
    let mut places = vec![place(header.address, header.size).unwrap(); 8];
    places.extend(
        header
            .sections
            .iter()
            .filter_map(|s| place(s.address, s.size.filter(|&n| n > 0)?)),
    );
    let mut rng = Rng(0x0A07);
    let seeds: Vec<u64> = (0..160).map(|_| rng.below(usize::MAX) as u64 | 1).collect();
    turbonop_par::map(&seeds, 4, |&seed| {
        let mut rng = Rng(seed);
        let mut data = good.clone();
        for _ in 0..=rng.below(12) {
            let place = &places[rng.below(places.len())];
            let at = place.start + rng.below(place.len());
            data[at] = u8::try_from(rng.below(256)).unwrap();
        }
        if let Ok(image) = AnyImage::parse(&data)
            && let Some(program) = NativeAot::find(&image)
        {
            program.walk();
        }
    });
}
