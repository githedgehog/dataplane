// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! `scan_dump`: this machine's hardware scan as YAML, as init sees it. `scan_dump cpus [<pci>...]`:
//! its PUs as placement sees them, and those near each PCI device.

use dataplane_hardware::cpu::CpuTopology;

fn main() {
    let scan = dataplane_hardware::Node::scan_all().expect("a hardware scan");
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "cpus") {
        for pu in CpuTopology::of(&scan).pus {
            println!("{pu:?}");
        }
        for pci in &args[1..] {
            let address = pci.as_str().try_into().expect("a PCI address");
            println!("near {pci}: {:?}", CpuTopology::near(&scan, address));
        }
        return;
    }
    print!("{}", serde_yaml_ng::to_string(&scan).expect("YAML"));
}
