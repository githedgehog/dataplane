// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Decode memory captured from real modules (see `fixtures/capture.sh`) and check the result
//! against what `ethtool --json -m` made of the same module at the same moment.

#![allow(clippy::unwrap_used, clippy::float_cmp)]

use std::path::PathBuf;

use dataplane_transceiver::{
    Block, Capture, Detail, Eeprom, HALF, I2cAddress, Image, Module, Reach, Region, RxPowerKind,
    decode, read,
};
use serde_json::Value;

/// Module memory served from a fixture directory, remembering what was asked for.
struct Fixture {
    dir: PathBuf,
    asked: Vec<Region>,
}

#[derive(Debug)]
struct NotCaptured;

impl Fixture {
    fn new(name: &str) -> Self {
        // Read the crate's location at run time, not with `env!`: test archives built in the nix
        // sandbox run on the host, where the build path does not exist. nextest's
        // `--workspace-remap` (and plain `cargo test`) set this to where the sources are.
        let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
            .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from);
        let dir = manifest_dir.join("tests/fixtures").join(name);
        Self {
            dir,
            asked: Vec::new(),
        }
    }

    fn ethtool(&self) -> Value {
        let text = std::fs::read_to_string(self.dir.join("ethtool.json")).unwrap();
        let mut modules: Vec<Value> = serde_json::from_str(&text).unwrap();
        modules.remove(0)
    }
}

impl Eeprom for Fixture {
    type Error = NotCaptured;

    fn read(&mut self, region: Region) -> Result<Block, NotCaptured> {
        self.asked.push(region);
        let file = match region {
            Region::Lower(I2cAddress::A0) => "lower.bin".to_owned(),
            Region::Lower(I2cAddress::A2) => "a2-lower.bin".to_owned(),
            Region::Upper {
                address: I2cAddress::A0,
                bank: 0,
                page,
            } => format!("page-{page:02x}.bin"),
            Region::Upper { .. } => return Err(NotCaptured),
        };
        let bytes = std::fs::read(self.dir.join(file)).map_err(|_| NotCaptured)?;
        Block::try_from(bytes.as_slice()).map_err(|_| NotCaptured)
    }
}

fn number(value: &Value) -> f64 {
    value.as_f64().unwrap()
}

/// Whether `ours` rounds to what ethtool printed, which it does to 4 decimal places.
fn close(ours: f64, theirs: &Value) {
    let theirs = number(theirs);
    assert!((ours - theirs).abs() < 0.000_051, "{ours} != {theirs}");
}

/// Whether a live reading is within `tolerance` (relative) of what ethtool read moments later;
/// monitors drift between reads.
fn within(tolerance: f64, ours: f64, theirs: &Value) {
    let theirs = number(theirs);
    assert!(
        (ours - theirs).abs() <= theirs.abs() * tolerance + 0.000_051,
        "{ours} !~ {theirs}"
    );
}

/// A slowly changing reading: temperature, supply, bias.
fn near(ours: f64, theirs: &Value) {
    within(0.03, ours, theirs);
}

/// Optical power, which wanders further between reads: an Intel CWDM4's moved by over 3 %
/// between a capture and the `ethtool -m` run right after it.
fn near_power(ours: f64, theirs: &Value) {
    within(0.06, ours, theirs);
}

/// What every module says about itself, optics or not.
fn check_identity(module: &Module, ethtool: &Value) {
    let inventory = &module.inventory;
    assert_eq!(
        u64::from(module.identifier.raw()),
        ethtool["identifier"].as_u64().unwrap()
    );
    assert_eq!(inventory.vendor, ethtool["vendor_name"]);
    assert_eq!(inventory.part_number, ethtool["vendor_pn"]);
    assert_eq!(inventory.revision, ethtool["vendor_rev"]);
    assert_eq!(inventory.serial_number, ethtool["vendor_sn"]);
    // ethtool prints a blank lot code as underscores; the decoder trims it.
    let date_code = ethtool["date_code"].as_str().unwrap();
    assert_eq!(inventory.date_code, date_code.trim_end_matches(['_', ' ']));
    let oui: Vec<u64> = inventory.oui.iter().map(|b| u64::from(*b)).collect();
    assert_eq!(serde_json::to_value(oui).unwrap(), ethtool["vendor_oui"]);
    assert_eq!(
        u64::from(inventory.connector.raw()),
        ethtool["connector"].as_u64().unwrap()
    );
}

/// Identity, monitors, thresholds and flags of an optical module.
fn check_against_ethtool(module: &Module, ethtool: &Value) {
    check_identity(module, ethtool);
    let inventory = &module.inventory;
    close(
        inventory.wavelength.unwrap().nanometres(),
        &ethtool["laser_wavelength"],
    );

    let monitors = &module.monitors;
    near(
        monitors.temperature.unwrap().celsius(),
        &ethtool["module_temperature_measurement"],
    );
    near(
        monitors.supply.unwrap().volts(),
        &ethtool["module_voltage_measurement"],
    );
    assert_eq!(monitors.rx_power_kind, RxPowerKind::Average);
    for (lane, readings) in monitors.lanes.iter().enumerate() {
        near(
            readings.tx_bias.unwrap().milliamps(),
            &ethtool["laser_tx_bias_current"][lane],
        );
        near_power(
            readings.tx_power.unwrap().milliwatts(),
            &ethtool["transmit_avg_optical_power"][lane],
        );
        near_power(
            readings.rx_power.unwrap().milliwatts(),
            &ethtool["rx_power"]["values"][lane],
        );
    }

    let thresholds = module.thresholds.unwrap();
    let temperature = thresholds.temperature.unwrap();
    close(
        temperature.high_alarm.celsius(),
        &ethtool["module_temperature"]["high_alarm_threshold"],
    );
    close(
        temperature.low_warning.celsius(),
        &ethtool["module_temperature"]["low_warning_threshold"],
    );
    let supply = thresholds.supply.unwrap();
    close(
        supply.low_alarm.volts(),
        &ethtool["module_voltage"]["low_alarm_threshold"],
    );
    let bias = thresholds.tx_bias.unwrap();
    close(
        bias.high_warning.milliamps(),
        &ethtool["laser_bias_current"]["high_warning_threshold"],
    );
    let tx_power = thresholds.tx_power.unwrap();
    close(
        tx_power.low_alarm.milliwatts(),
        &ethtool["laser_output_power"]["low_alarm_threshold"],
    );
    let rx_power = thresholds.rx_power.unwrap();
    close(
        rx_power.high_alarm.milliwatts(),
        &ethtool["laser_rx_power"]["high_alarm_threshold"],
    );

    let flags = module.flags.as_ref().unwrap();
    for (lane, lane_flags) in flags.lanes.iter().enumerate() {
        assert_eq!(
            lane_flags.rx_los,
            ethtool["rx_loss_of_signal"][lane].as_bool()
        );
        assert_eq!(lane_flags.tx_fault, ethtool["tx_fault"][lane].as_bool());
        assert_eq!(
            lane_flags.rx_power.high_alarm,
            ethtool["laser_rx_power_high_alarm"][lane]
                .as_bool()
                .unwrap()
        );
    }
}

#[test]
fn qsfp112_matches_ethtool() {
    for name in ["qsfp112-sr4-fs-port0", "qsfp112-sr4-fs-port1"] {
        let mut fixture = Fixture::new(name);
        let (module, _) = read(&mut fixture, Capture::new()).unwrap();
        check_against_ethtool(&module, &fixture.ethtool());

        assert_eq!(
            module.monitors.lanes.len(),
            4,
            "{name}: byte 00h:210 leaves 4 lanes"
        );
        let Detail::Cmis(cmis) = &module.detail else {
            panic!("{name}: not decoded as CMIS")
        };
        assert!(!cmis.flat_memory);
        assert_eq!((cmis.revision.major, cmis.revision.minor), (5, 2));
        assert_eq!(cmis.power_class, 8);
        assert_eq!(cmis.max_power_milliwatts, 9_000);
        assert_eq!(cmis.media_type, 0x01, "multimode fibre");
        assert_eq!(cmis.data_path.len(), 4);
        assert!(!cmis.applications.is_empty());
        assert_eq!(cmis.applications[0].media_lanes, 4);
        assert_eq!(
            cmis.active_applications,
            [4, 4, 4, 4],
            "{name}: 11h:206-209"
        );
        assert_eq!(cmis.active_application(), Some(4));
        assert!(cmis.active().is_some());
    }
}

/// QSFP28 modules from both ports: Mellanox 100G-QSFP28-SR4 (multimode, describing itself as a
/// 50 m cable assembly) and Intel CWDM4 (single mode, LC). All claim SFF-8636 revision 2.5-2.7,
/// so they leave the temperature and supply bits of byte 220 clear and exercise the decoder's
/// fallback for modules older than revision 2.8. The Intel modules answer page 01h, which they do
/// not advertise, with page 00h.
#[test]
fn qsfp28_matches_ethtool() {
    use dataplane_transceiver::sff8636::Detail as Sff8636;

    for name in [
        "qsfp28-sr4-mellanox-port0",
        "qsfp28-sr4-mellanox-port1",
        "qsfp28-cwdm4-intel-port0",
        "qsfp28-cwdm4-intel-port1",
    ] {
        let mut fixture = Fixture::new(name);
        let (module, _) = read(&mut fixture, Capture::new()).unwrap();
        let ethtool = fixture.ethtool();
        check_against_ethtool(&module, &ethtool);

        assert_eq!(module.monitors.lanes.len(), 4, "{name}");
        let Detail::Sff8636(Sff8636 {
            flat_memory,
            lengths,
            encoding,
            ..
        }) = &module.detail
        else {
            panic!("{name}: not decoded as SFF-8636")
        };
        assert!(!flat_memory);
        assert_eq!(u64::from(*encoding), ethtool["encoding"].as_u64().unwrap());
        // ethtool prints an absent length as 0. Byte 146 of a module without a separable connector
        // is a cable length, as ethtool reads it.
        let length = |ours: Option<u16>, key: &str| {
            assert_eq!(
                u64::from(ours.unwrap_or(0)),
                ethtool[key].as_u64().unwrap(),
                "{name}: {key}"
            );
        };
        length(lengths.smf_km, "length_(smf)");
        length(lengths.om3_metres, "length_(om3)");
        length(lengths.om2_metres, "length_(om2)");
        length(lengths.om1_metres, "length_(om1)");
        length(lengths.cable_metres, "length_(copper_or_active_cable)");
        assert_eq!(lengths.om4_metres, None);
        assert_eq!(
            fixture.asked,
            [
                Region::Lower(I2cAddress::A0),
                Region::upper(0x00),
                Region::upper(0x03),
            ],
            "{name}"
        );
    }
}

/// A 1.5 m passive copper QSFP112 cable (400G) between the ports. It is flat memory, so it has no
/// monitors, thresholds or flags, and it answers pages 01h, 02h and 11h with page 00h: a decoder
/// that ignored the flat memory bit would decode garbage.
#[test]
fn qsfp112_dac_matches_ethtool() {
    use dataplane_transceiver::cmis::{CopperAttenuation, Detail as Cmis};

    for name in ["qsfp112-dac-port0", "qsfp112-dac-port1"] {
        let mut fixture = Fixture::new(name);
        let (module, _) = read(&mut fixture, Capture::new()).unwrap();
        let ethtool = fixture.ethtool();
        check_identity(&module, &ethtool);
        assert_eq!(
            fixture.asked,
            [Region::Lower(I2cAddress::A0), Region::upper(0x00)],
            "{name}"
        );
        assert_eq!(module.inventory.wavelength, None);
        assert_eq!(module.monitors, Default::default());
        assert_eq!(module.thresholds, None);
        assert_eq!(module.flags, None);

        let Detail::Cmis(Cmis {
            flat_memory,
            power_class,
            max_power_milliwatts,
            cable_length,
            copper_attenuation,
            media_technology,
            data_path,
            active_applications,
            ..
        }) = &module.detail
        else {
            panic!("{name}: not decoded as CMIS")
        };
        assert!(flat_memory);
        assert!(data_path.is_empty());
        assert!(
            active_applications.is_empty(),
            "{name}: flat memory has no page 11h"
        );
        assert_eq!(
            u64::from(*power_class),
            ethtool["power_class"].as_u64().unwrap()
        );
        close(
            f64::from(*max_power_milliwatts) / 1000.0,
            &ethtool["max_power"],
        );
        let Some(Reach::UpTo(length)) = cable_length else {
            panic!("{name}: no cable length")
        };
        close(length.metres(), &ethtool["cable_assembly_length"]);
        let attenuation = |key: &str| u8::try_from(ethtool[key].as_u64().unwrap()).unwrap();
        assert_eq!(
            *copper_attenuation,
            Some(CopperAttenuation {
                at_5_ghz: attenuation("attenuation_at_5ghz"),
                at_7_ghz: attenuation("attenuation_at_7ghz"),
                at_12_9_ghz: attenuation("attenuation_at_12.9ghz"),
                at_25_8_ghz: attenuation("attenuation_at_25.8ghz"),
            })
        );
        assert_eq!(
            u64::from(*media_technology),
            ethtool["transmitter_technology"].as_u64().unwrap()
        );
    }
}

/// An HP-branded Mellanox 40G passive copper QSFP+ cable from 2012 (498385-B25) between the
/// ports: flat memory, no revision, no monitors, and pages 01h-03h answered with page 00h.
#[test]
fn qsfp_dac_matches_ethtool() {
    use dataplane_transceiver::sff8636::{CopperAttenuation, Detail as Sff8636};

    for name in ["qsfp28-dac-port0", "qsfp28-dac-port1"] {
        let mut fixture = Fixture::new(name);
        let (module, _) = read(&mut fixture, Capture::new()).unwrap();
        let ethtool = fixture.ethtool();
        check_identity(&module, &ethtool);
        assert_eq!(
            fixture.asked,
            [Region::Lower(I2cAddress::A0), Region::upper(0x00)],
            "{name}"
        );
        assert_eq!(module.inventory.wavelength, None);
        // ethtool prints 0 for monitors the module does not have.
        assert_eq!(module.monitors.temperature, None);
        assert_eq!(module.monitors.supply, None);
        assert!(module.monitors.lanes.is_empty());
        assert_eq!(module.thresholds, None);

        let Detail::Sff8636(Sff8636 {
            flat_memory,
            lengths,
            copper_attenuation,
            ..
        }) = &module.detail
        else {
            panic!("{name}: not decoded as SFF-8636")
        };
        assert!(flat_memory);
        assert_eq!(
            lengths.cable_metres.map(u64::from),
            ethtool["length_(copper_or_active_cable)"].as_u64()
        );
        let CopperAttenuation {
            at_2_5_ghz,
            at_5_ghz,
            at_7_ghz,
            at_12_9_ghz,
            ..
        } = copper_attenuation.unwrap();
        let attenuation = |key: &str| ethtool[key].as_u64().map(|db| u8::try_from(db).unwrap());
        assert_eq!(at_2_5_ghz, attenuation("attenuation_at_2.5ghz"));
        assert_eq!(at_5_ghz, attenuation("attenuation_at_5.0ghz"));
        // ethtool 7.1 prints the 2.5 and 5.0 GHz bytes (186, 187) again for 7.0 and 12.9 GHz;
        // SFF-8636 Table 6-15 puts those at bytes 188 and 189, which this cable leaves at 0.
        let page00 = std::fs::read(fixture.dir.join("page-00.bin")).unwrap();
        let raw = |byte: usize| Some(page00[byte - HALF]).filter(|db| *db != 0);
        assert_eq!(at_7_ghz, raw(188));
        assert_eq!(at_12_9_ghz, raw(189));
    }
}

/// An OEM SFP-10G-T (10GBASE-T over RJ45) in each port, through QSFP-to-SFP adapters. It describes
/// itself as a 10GBASE-SR optic, LC connector and all, and reports fixed optical readings (6 mA,
/// 0.5 mW, 0.4 mW) so that hosts accepting only optics take it; its temperature and supply are
/// real. Its diagnostics are the first real read of SFF-8472's second bus address, A2h.
#[test]
fn sfp_matches_ethtool() {
    use dataplane_transceiver::sff8472::{Detail as Sff8472, Links};

    for name in ["sfp-10g-t-port0", "sfp-10g-t-port1"] {
        let mut fixture = Fixture::new(name);
        let (module, _) = read(&mut fixture, Capture::new()).unwrap();
        let ethtool = fixture.ethtool();
        check_identity(&module, &ethtool);
        assert_eq!(
            fixture.asked,
            [Region::Lower(I2cAddress::A0), Region::Lower(I2cAddress::A2)],
            "{name}"
        );
        close(
            module.inventory.wavelength.unwrap().nanometres(),
            &ethtool["laser_wavelength"],
        );

        let monitors = &module.monitors;
        // The 10GBASE-T PHY makes the temperature swing by a degree or two between reads seconds
        // apart, too far for a relative tolerance against ethtool's later read. Check the decode
        // exactly against the captured bytes, and ethtool's reading only loosely.
        let a2 = std::fs::read(fixture.dir.join("a2-lower.bin")).unwrap();
        let temperature = monitors.temperature.unwrap();
        assert_eq!(temperature.raw(), i16::from_be_bytes([a2[96], a2[97]]));
        let theirs = number(&ethtool["module_temperature_measurement"]);
        assert!(
            (temperature.celsius() - theirs).abs() < 4.0,
            "{name}: {temperature} vs {theirs}"
        );
        near(
            monitors.supply.unwrap().volts(),
            &ethtool["module_voltage_measurement"],
        );
        assert_eq!(monitors.rx_power_kind, RxPowerKind::Average);
        let [lane] = monitors.lanes.as_slice() else {
            panic!("{name}: an SFP has one lane")
        };
        close(
            lane.tx_bias.unwrap().milliamps(),
            &ethtool["laser_tx_bias_current"],
        );
        close(
            lane.tx_power.unwrap().milliwatts(),
            &ethtool["transmit_avg_optical_power"],
        );
        close(
            lane.rx_power.unwrap().milliwatts(),
            &ethtool["rx_power"]["value"],
        );

        let thresholds = module.thresholds.unwrap();
        let bounds = |key: &str| &ethtool[key];
        let temperature = thresholds.temperature.unwrap();
        close(
            temperature.high_alarm.celsius(),
            &bounds("module_temperature")["high_alarm_threshold"],
        );
        close(
            temperature.low_alarm.celsius(),
            &bounds("module_temperature")["low_alarm_threshold"],
        );
        let supply = thresholds.supply.unwrap();
        close(
            supply.low_warning.volts(),
            &bounds("module_voltage")["low_warning_threshold"],
        );
        let bias = thresholds.tx_bias.unwrap();
        close(
            bias.high_alarm.milliamps(),
            &bounds("laser_bias_current")["high_alarm_threshold"],
        );
        let tx_power = thresholds.tx_power.unwrap();
        close(
            tx_power.low_alarm.milliwatts(),
            &bounds("laser_output_power")["low_alarm_threshold"],
        );
        let rx_power = thresholds.rx_power.unwrap();
        close(
            rx_power.low_warning.milliwatts(),
            &bounds("laser_rx_power")["low_warning_threshold"],
        );

        let flags = module.flags.as_ref().unwrap();
        assert!(!flags.temperature.any() && !flags.supply.any());
        assert!(!flags.lanes[0].tx_power.any() && !flags.lanes[0].rx_power.any());

        let Detail::Sff8472(Sff8472 {
            compliance,
            encoding,
            nominal_rate,
            links: Links::Optical(links),
            ..
        }) = &module.detail
        else {
            panic!("{name}: not decoded as an optical SFF-8472 module")
        };
        let codes: Vec<u64> = ethtool["transceiver_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|code| code.as_u64().unwrap())
            .collect();
        // ethtool lists byte 36 after bytes 3-10.
        assert_eq!(compliance.map(u64::from), codes[..8]);
        assert_eq!(u64::from(*encoding), ethtool["encoding"].as_u64().unwrap());
        assert_eq!(
            nominal_rate.map(|rate| u64::from(rate.megabaud())),
            ethtool["br_nominal"].as_u64()
        );
        let metres = |reach: Option<Reach>| match reach {
            Some(Reach::UpTo(length)) => length.metres(),
            other => panic!("{name}: unexpected reach {other:?}"),
        };
        close(metres(links.om3), &ethtool["length_(om3)"]);
        close(metres(links.om2), &ethtool["length_(om2)"]);
        close(metres(links.om1), &ethtool["length_(om1)"]);
        assert_eq!(links.single_mode_km, None);
    }
}

#[test]
fn only_advertised_pages_are_read() {
    let mut fixture = Fixture::new("qsfp112-sr4-fs-port0");
    read(&mut fixture, Capture::new()).unwrap();
    // The module answers every page, so reading an unadvertised one would go unnoticed otherwise.
    assert_eq!(
        fixture.asked,
        [
            Region::Lower(I2cAddress::A0),
            Region::upper(0x00),
            Region::upper(0x01),
            Region::upper(0x02),
            Region::banked(0, 0x11),
        ]
    );
}

#[test]
fn a_refresh_reads_only_what_changes() {
    let mut fixture = Fixture::new("qsfp112-sr4-fs-port0");
    let (first, image) = read(&mut fixture, Capture::new()).unwrap();
    fixture.asked.clear();
    let (second, _) = read(&mut fixture, Capture::refresh(image)).unwrap();
    assert_eq!(
        fixture.asked,
        [Region::Lower(I2cAddress::A0), Region::banked(0, 0x11)]
    );
    assert_eq!(first, second);
}

#[test]
fn flat_memory_needs_only_page_zero() {
    let mut fixture = Fixture::new("qsfp112-sr4-fs-port0");
    let mut lower = fixture.read(Region::Lower(I2cAddress::A0)).unwrap();
    lower[2] |= 0x80; // 00h:2.7, flat memory
    let page00 = fixture.read(Region::upper(0x00)).unwrap();
    let mut capture = Capture::new();
    let mut asked = Vec::new();
    while let Some(region) = capture.next_region() {
        asked.push(region);
        match region {
            Region::Lower(I2cAddress::A0) => capture.provide(region, lower),
            Region::Upper { page: 0, .. } => capture.provide(region, page00),
            _ => capture.unreadable(region),
        }
    }
    assert_eq!(asked, [Region::Lower(I2cAddress::A0), Region::upper(0x00)]);
    let (module, _) = capture.finish().unwrap();
    assert!(module.monitors.lanes.is_empty());
    assert_eq!(module.monitors.temperature, None);
    assert_eq!(module.thresholds, None);
    assert_eq!(module.flags, None);
}

#[test]
fn cmis_arbitrary_memory_never_panics() {
    bolero::check!()
        .with_type::<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)>()
        .for_each(|(lower, page00, page01, page02, page11)| {
            let block = |bytes: &Vec<u8>| {
                let mut block = [0u8; HALF];
                for (to, from) in block.iter_mut().zip(bytes) {
                    *to = *from;
                }
                block
            };
            let mut image = Image::new();
            let mut lower = block(lower);
            lower[0] = 0x1e; // keep it CMIS
            image.insert(Region::Lower(I2cAddress::A0), lower);
            image.insert(Region::upper(0x00), block(page00));
            image.insert(Region::upper(0x01), block(page01));
            image.insert(Region::upper(0x02), block(page02));
            for bank in 0..4 {
                image.insert(Region::banked(bank, 0x11), block(page11));
            }
            let module = dataplane_transceiver::decode(&image).unwrap();
            assert!(module.monitors.lanes.len() <= 32);
        });
}

/// A captured module read in full, to be edited into modules nobody had to hand.
fn image(name: &str) -> Image {
    read(&mut Fixture::new(name), Capture::new()).unwrap().1
}

/// The captured QSFP112 SR4 read in full.
fn qsfp112_sr4() -> Image {
    image("qsfp112-sr4-fs-port0")
}

/// Change one half page of `image`.
fn edit(image: &mut Image, region: Region, change: impl FnOnce(&mut Block)) {
    let mut block = *image.block(region).unwrap();
    change(&mut block);
    image.insert(region, block);
}

/// CMIS Table 6-1: an application's host lane count covers one instance of it, so four 100G
/// instances of two host lanes each occupy all eight.
#[test]
fn a_breakout_reports_every_host_lane() {
    let mut image = qsfp112_sr4();
    edit(&mut image, Region::Lower(I2cAddress::A0), |lower| {
        lower[88] = 0x21; // two host lanes, one media lane
        lower[89] = 0b0101_0101; // starting on host lane 1, 3, 5 or 7
        lower[90] = 0xff; // the end of the list
    });
    let Detail::Cmis(cmis) = decode(&image).unwrap().detail else {
        panic!("not decoded as CMIS")
    };
    assert_eq!(cmis.applications.len(), 1);
    assert_eq!(cmis.data_path.len(), 8);
}

/// CMIS Table 8-80: Tx LOS and Tx CDR LOL are per host lane, so a module with eight host lanes
/// and four media lanes reports them for host lanes 5 to 8 too.
#[test]
fn host_side_flags_cover_every_host_lane() {
    let mut image = qsfp112_sr4();
    edit(&mut image, Region::Lower(I2cAddress::A0), |lower| {
        lower[88] = 0x84; // eight host lanes, four media lanes
        lower[89] = 0b0000_0001;
        lower[90] = 0xff;
    });
    edit(&mut image, Region::upper(0x00), |page| {
        page[210 - HALF] = 0xf0
    }); // media lanes 1-4
    edit(&mut image, Region::upper(0x01), |page| {
        page[157 - HALF] |= 0b0110
    }); // Tx LOS, Tx LOL
    edit(&mut image, Region::banked(0, 0x11), |page| {
        page[136 - HALF] = 0x80; // Tx LOS, host lane 8
        page[137 - HALF] = 0x80; // Tx CDR LOL, host lane 8
    });
    let module = decode(&image).unwrap();
    assert_eq!(module.monitors.lanes.len(), 4);
    let lanes = module.flags.unwrap().lanes;
    assert_eq!(lanes.len(), 8);
    assert_eq!(lanes[7].tx_los, Some(true));
    assert_eq!(lanes[7].tx_lol, Some(true));
    assert_eq!(lanes[7].rx_los, None, "host lane 8 has no media lane 8");
    assert!(lanes[..7].iter().all(|lane| lane.tx_los == Some(false)));
}

/// A bank that could not be read ends the lane lists rather than letting a later bank's lanes
/// take its lanes' places.
#[test]
fn an_unreadable_bank_does_not_renumber_lanes() {
    let mut image = qsfp112_sr4();
    edit(&mut image, Region::upper(0x01), |page| {
        page[142 - HALF] = (page[142 - HALF] & !0b11) | 0b01; // banks 0 and 1
    });
    let bank0 = *image.block(Region::banked(0, 0x11)).unwrap();
    image.insert(Region::banked(1, 0x11), bank0);
    image.mark_unreadable(Region::banked(0, 0x11));
    let module = decode(&image).unwrap();
    assert!(module.monitors.lanes.is_empty());
    assert!(module.flags.unwrap().lanes.is_empty());
    let Detail::Cmis(cmis) = module.detail else {
        panic!("not decoded as CMIS")
    };
    assert!(cmis.data_path.is_empty());

    // With bank 1 missing instead, bank 0's lanes keep their numbers and the list ends there.
    let original = decode(&qsfp112_sr4()).unwrap().monitors.lanes;
    let mut image = qsfp112_sr4();
    edit(&mut image, Region::upper(0x01), |page| {
        page[142 - HALF] = (page[142 - HALF] & !0b11) | 0b01;
    });
    image.mark_unreadable(Region::banked(1, 0x11));
    let module = decode(&image).unwrap();
    assert_eq!(
        module.monitors.lanes.len(),
        8,
        "every lane of bank 0, none of bank 1"
    );
    assert_eq!(module.monitors.lanes[..original.len()], original[..]);
}

/// What switches would report about each fixture's module.
#[test]
fn fixtures_summarize_as_switches_would() {
    struct Expected {
        form_factor: &'static str,
        connector: Option<&'static str>,
        cable: &'static str,
        metres: Option<f64>,
        description: &'static str,
    }
    let fibre = |form_factor, connector, description| Expected {
        form_factor,
        connector: Some(connector),
        cable: "FIBER",
        metres: None,
        description,
    };
    let assembly = |form_factor, cable, metres, description| Expected {
        form_factor,
        connector: Some("NO_SEPARABLE_CONNECTOR"),
        cable,
        metres: Some(metres),
        description,
    };
    for (name, expected) in [
        (
            "sfp-10g-t-port0",
            fibre("SFP_PLUS", "LC_CONNECTOR", "SFP+ 10GBASE-SR"),
        ),
        (
            "qsfp28-cwdm4-intel-port0",
            fibre("QSFP28", "LC_CONNECTOR", "QSFP28 100GBASE-CWDM4"),
        ),
        (
            "qsfp28-sr4-mellanox-port0",
            assembly("QSFP28", "AOC", 50.0, "QSFP28 100GBASE-SR4-AOC-50.0M"),
        ),
        (
            "qsfp28-dac-port0",
            assembly("QSFP_PLUS", "DAC", 7.0, "QSFP+ DAC-7.0M"),
        ),
        (
            "qsfp112-sr4-fs-port0",
            fibre("QSFP112", "MPOx12_CONNECTOR", "QSFP112 400G-VR4"),
        ),
        (
            "qsfp112-dac-port0",
            assembly("QSFP112", "DAC", 1.5, "QSFP112 400GBASE-CR4-DAC-1.5M"),
        ),
    ] {
        let mut fixture = Fixture::new(name);
        let (module, _) = read(&mut fixture, Capture::new()).unwrap();
        let summary = module.summary();
        assert_eq!(summary.form_factor, expected.form_factor, "{name}");
        assert_eq!(summary.connector_type, expected.connector, "{name}");
        assert_eq!(
            summary.cable.map(|cable| cable.name()),
            Some(expected.cable),
            "{name}"
        );
        assert_eq!(
            summary.cable_length.map(|length| length.metres()),
            expected.metres,
            "{name}"
        );
        assert_eq!(summary.description, expected.description, "{name}");
    }
}

/// Modules the fixtures do not cover, classified from what their memory says.
#[test]
fn edited_fixtures_classify_their_cables() {
    let summary = |image: &Image| decode(image).unwrap().summary();

    // An active SFP cable with a copper pigtail, but no extended compliance code saying copper.
    let mut sfp = image("sfp-10g-t-port0");
    edit(&mut sfp, Region::Lower(I2cAddress::A0), |a0| {
        a0[2] = 0x21;
        a0[8] = 1 << 3;
        a0[36] = 0;
    });
    assert_eq!(summary(&sfp).cable.map(|cable| cable.name()), Some("DAC"));

    // A0h:18 at its maximum says longer than 254 m, which is no length; A0h:19 says how long.
    edit(&mut sfp, Region::Lower(I2cAddress::A0), |a0| {
        a0[18] = 0xff;
        a0[19] = 0;
    });
    assert_eq!(summary(&sfp).cable_length, None);
    edit(&mut sfp, Region::Lower(I2cAddress::A0), |a0| {
        a0[19] = 0b01 << 6 | 3
    });
    assert_eq!(
        summary(&sfp).cable_length.map(|length| length.metres()),
        Some(3.0)
    );

    // A QSFP28 with an RJ45 connector.
    let mut qsfp = image("qsfp28-cwdm4-intel-port0");
    edit(&mut qsfp, Region::upper(0x00), |page| {
        page[130 - HALF] = 0x22
    });
    assert_eq!(summary(&qsfp).cable.map(|cable| cable.name()), Some("RJ45"));

    // 00h:146 on a separable module that is not 850 nm: no cable to give a length to.
    let mut qsfp = image("qsfp28-cwdm4-intel-port0");
    edit(&mut qsfp, Region::upper(0x00), |page| page[146 - HALF] = 3);
    assert_eq!(summary(&qsfp).cable_length, None);
}
