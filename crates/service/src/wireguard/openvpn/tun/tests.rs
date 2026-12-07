use super::*;
use rtnetlink::{packet_core::DefaultNla, packet_route::link::InfoTun};

fn fixture(id: Uuid) -> LinkMessage {
    let mut message = LinkUnspec::new_with_index(42)
        .name(name(id))
        .alias(alias(id))
        .up()
        .mtu(1400)
        .build();
    message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::Tun),
        LinkInfo::Data(InfoData::Tun(
            [(3, 1), (4, 0), (5, 0), (6, 0), (7, 0)]
                .into_iter()
                .map(|(kind, value)| InfoTun::Other(DefaultNla::new(kind, vec![value])))
                .collect(),
        )),
    ]));
    message
}

#[test]
fn requires_owned_raw_nonpersistent_single_queue_tun() {
    let id = Uuid::new_v4();
    let good = fixture(id);
    assert!(owned(&good, id, Some(1400)));
    assert!(!owned(&good, Uuid::new_v4(), None));
    assert!(!owned(&good, id, Some(1500)));
    let mut down = good.clone();
    down.header.flags.remove(LinkFlags::Up);
    assert!(owned(&down, id, None));
    assert!(!owned(&down, id, Some(1400)));
    for kind in 3..=7 {
        for mode in 0..4 {
            let mut bad = good.clone();
            let LinkAttribute::LinkInfo(info) = bad.attributes.last_mut().unwrap() else {
                panic!()
            };
            let LinkInfo::Data(InfoData::Tun(fields)) = &mut info[1] else {
                panic!()
            };
            let position = fields
                .iter()
                .position(|field| field.kind() == kind)
                .unwrap();
            match mode {
                0 => {
                    fields.remove(position);
                }
                1 => fields[position] = InfoTun::Other(DefaultNla::new(kind, vec![255])),
                2 => fields[position] = InfoTun::Other(DefaultNla::new(kind, vec![0, 0])),
                _ => fields.push(fields[position].clone()),
            }
            assert!(!owned(&bad, id, None));
        }
    }
    for i in 0..good.attributes.len() {
        let mut bad = good.clone();
        bad.attributes.remove(i);
        assert!(!owned(&bad, id, Some(1400)));
    }
}
