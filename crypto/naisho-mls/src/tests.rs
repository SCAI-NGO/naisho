// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;

fn client(name: &str) -> Client {
    let mut c = Client::generate().unwrap();
    c.set_credential(name.as_bytes().to_vec()).unwrap();
    c
}

fn join(c: &mut Client, welcome: &[u8]) -> Vec<u8> {
    let info = c.stage_welcome(welcome).unwrap();
    c.accept_welcome(&info.group_id).unwrap();
    info.group_id
}

#[test]
fn group_lifecycle() {
    let mut a = client("alice");
    let mut b = client("bob");
    let mut c = client("carol");

    let g = a.create_group().unwrap();
    let kp = b.key_packages(1, false).unwrap();
    let info = a.key_package_info(&kp[0]).unwrap();
    assert_eq!(info.credential, b"bob");
    assert_eq!(info.sig_key, b.signature_public_key());
    let mut bad = kp[0].clone();
    let n = bad.len();
    bad[n - 5] ^= 1;
    assert!(a.key_package_info(&bad).is_err());
    let out = a.add_members(&g, &kp).unwrap();
    a.merge_pending(&g).unwrap();
    let gb = join(&mut b, out.welcome.as_ref().unwrap());
    assert_eq!(g, gb);
    assert_eq!(a.export_secret(&g, "naisho/v1/route", &g, 32).unwrap(), b.export_secret(&g, "naisho/v1/route", &g, 32).unwrap());

    let ct = a.encrypt(&g, b"hello").unwrap();
    let p = b.process(&ct).unwrap();
    assert_eq!(p.kind, "app");
    assert_eq!(p.plaintext.as_deref(), Some(&b"hello"[..]));
    assert_eq!(p.sender.unwrap().credential, b"alice");

    // Add carol from bob; alice sees a staged commit naming carol.
    let kp = c.key_packages(0, true).unwrap();
    let out = b.add_members(&g, &kp).unwrap();
    b.merge_pending(&g).unwrap();
    let p = a.process(&out.commit).unwrap();
    assert_eq!(p.kind, "commit");
    assert!(p.staged);
    assert_eq!(p.added[0].credential, b"carol");
    a.merge_staged(&g).unwrap();
    join(&mut c, out.welcome.as_ref().unwrap());
    assert_eq!(a.members(&g).unwrap().len(), 3);

    // Remove bob.
    let bob_index = a.members(&g).unwrap().iter().find(|m| m.credential == b"bob").unwrap().index;
    let out = a.remove_members(&g, &[bob_index]).unwrap();
    a.merge_pending(&g).unwrap();
    let p = b.process(&out.commit).unwrap();
    assert!(p.self_removed);
    b.merge_staged(&g).unwrap();
    assert!(!b.is_active(&g).unwrap());
    let p = c.process(&out.commit).unwrap();
    assert_eq!(p.removed[0].credential, b"bob");
    assert!(p.left.is_empty(), "removed by alice, not left");
    c.merge_staged(&g).unwrap();
    let ct = c.encrypt(&g, b"after").unwrap();
    assert_eq!(a.process(&ct).unwrap().plaintext.unwrap(), b"after");
}

#[test]
fn staged_commit_can_be_discarded() {
    let a = client("alice");
    let mut b = client("bob");
    let c = client("mallory");
    let g = a.create_group().unwrap();
    let out = a.add_members(&g, &b.key_packages(1, false).unwrap()).unwrap();
    a.merge_pending(&g).unwrap();
    join(&mut b, out.welcome.as_ref().unwrap());
    let epoch = b.epoch(&g).unwrap();

    let out = a.add_members(&g, &c.key_packages(1, false).unwrap()).unwrap();
    a.merge_pending(&g).unwrap();
    let p = b.process(&out.commit).unwrap();
    assert_eq!(p.added[0].credential, b"mallory");
    assert!(b.discard_staged(&g));
    assert_eq!(b.epoch(&g).unwrap(), epoch);
}

#[test]
fn state_survives_save_and_load() {
    let a = client("alice");
    let b = client("bob");
    let g = a.create_group().unwrap();
    let out = a.add_members(&g, &b.key_packages(1, false).unwrap()).unwrap();
    a.merge_pending(&g).unwrap();
    let mut b = Client::load(&b.save().unwrap()).unwrap();
    join(&mut b, out.welcome.as_ref().unwrap());
    let a = Client::load(&a.save().unwrap()).unwrap();
    let mut b = Client::load(&b.save().unwrap()).unwrap();
    let ct = a.encrypt(&g, b"persisted").unwrap();
    assert_eq!(b.process(&ct).unwrap().plaintext.unwrap(), b"persisted");
    assert_eq!(a.signature_public_key(), Client::load(&a.save().unwrap()).unwrap().signature_public_key());
}

#[test]
fn own_messages_are_recognised_and_ciphertext_is_padded() {
    let a = client("alice");
    let mut b = client("bob");
    let g = a.create_group().unwrap();
    let out = a.add_members(&g, &b.key_packages(1, false).unwrap()).unwrap();
    a.merge_pending(&g).unwrap();
    join(&mut b, out.welcome.as_ref().unwrap());
    let short = b.encrypt(&g, b"a").unwrap();
    let longer = b.encrypt(&g, &[7u8; 100]).unwrap();
    assert_eq!(short.len(), longer.len(), "both fit in one 256-byte padding block");
    let mut b2 = b;
    assert_eq!(b2.process(&short).unwrap().kind, "own");
}

#[test]
fn leaving_member_is_committed_by_another() {
    let mut a = client("alice");
    let mut b = client("bob");
    let g = a.create_group().unwrap();
    let out = a.add_members(&g, &b.key_packages(1, false).unwrap()).unwrap();
    a.merge_pending(&g).unwrap();
    join(&mut b, out.welcome.as_ref().unwrap());
    let proposal = b.leave_proposal(&g).unwrap();

    let p = a.process(&proposal).unwrap();
    assert_eq!(p.kind, "proposal");
    assert_eq!(p.removed[0].credential, b"bob");
    a.commit_pending(&g).unwrap();
    a.merge_pending(&g).unwrap();
    assert_eq!(a.members(&g).unwrap().len(), 1);
}

#[test]
fn a_third_member_sees_who_left_by_themselves() {
    let mut a = client("alice");
    let mut b = client("bob");
    let mut c = client("carol");
    let g = a.create_group().unwrap();
    let mut kps = b.key_packages(1, false).unwrap();
    kps.extend(c.key_packages(1, false).unwrap());
    let out = a.add_members(&g, &kps).unwrap();
    a.merge_pending(&g).unwrap();
    join(&mut b, out.welcome.as_ref().unwrap());
    join(&mut c, out.welcome.as_ref().unwrap());
    let bob_index = a.members(&g).unwrap().iter().find(|m| m.credential == b"bob").unwrap().index;
    let proposal = b.leave_proposal(&g).unwrap();
    a.process(&proposal).unwrap();
    c.process(&proposal).unwrap();
    let out = a.commit_pending(&g).unwrap();
    a.merge_pending(&g).unwrap();
    let p = c.process(&out.commit).unwrap();
    assert_eq!(p.removed[0].credential, b"bob");
    assert_eq!(p.left, vec![bob_index]);
}

#[test]
fn last_resort_key_package_survives_a_join() {
    let a = client("alice");
    let mut b = client("bob");
    let kp = b.key_packages(0, true).unwrap();
    let g1 = a.create_group().unwrap();
    let out1 = a.add_members(&g1, &kp).unwrap();
    a.merge_pending(&g1).unwrap();
    let g2 = a.create_group().unwrap();
    let out2 = a.add_members(&g2, &kp).unwrap();
    a.merge_pending(&g2).unwrap();
    join(&mut b, out1.welcome.as_ref().unwrap());
    join(&mut b, out2.welcome.as_ref().unwrap());
}

#[test]
fn replaces_a_member_in_one_commit() {
    let a = client("alice");
    let mut b = client("bob");
    let mut c = client("carol");
    let g = a.create_group().unwrap();
    let mut kps = b.key_packages(1, false).unwrap();
    kps.extend(c.key_packages(1, false).unwrap());
    let out = a.add_members(&g, &kps).unwrap();
    a.merge_pending(&g).unwrap();
    join(&mut b, out.welcome.as_ref().unwrap());
    join(&mut c, out.welcome.as_ref().unwrap());
    // Bob's restored device: a new client with the same name; his old leaf goes in the same commit.
    let mut b2 = client("bob");
    let bob_index = a.members(&g).unwrap().iter().find(|m| m.credential == b"bob").unwrap().index;
    let out = a.replace_members(&g, &[bob_index], &b2.key_packages(1, false).unwrap()).unwrap();
    a.merge_pending(&g).unwrap();
    let p = c.process(&out.commit).unwrap();
    assert_eq!(p.removed.len(), 1);
    assert_eq!(p.added.len(), 1);
    c.merge_staged(&g).unwrap();
    join(&mut b2, out.welcome.as_ref().unwrap());
    assert_eq!(a.members(&g).unwrap().len(), 3);
    assert!(a.replace_members(&g, &[], &[]).is_err());
}
