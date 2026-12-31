use super::*;
use crate::node::Node;
use std::{
    path::Path,
    sync::{Arc, Mutex},
    thread,
};
const NET: Network = Network::Test;
static GO: AtomicBool = AtomicBool::new(false);

type Nodes = [Arc<Mutex<Node>>; 3];
pub(super) fn trio() -> (Nodes, [Participant; 3]) {
    let nodes: Nodes = std::array::from_fn(|_| {
        let mut n = Node::open(NET, Path::new(":memory:")).unwrap();
        n.create_wallet(b"only public test").unwrap();
        Arc::new(Mutex::new(n))
    });
    let keys = nodes.each_ref().map(|n| Layer2::wallet(Arc::downgrade(n)));
    let [a, b, c] = keys.each_ref().map(|k| k.account(1).unwrap().encode(NET));
    assert!(Participant::new(keys[0].clone(), 1, NET, 0, &a, &c).is_err());
    assert!(Participant::new(keys[0].clone(), 1, NET, 0, &c, &c).is_err());
    let participants = [
        Participant::new(keys[0].clone(), 1, NET, 0, &b, &c).unwrap(),
        Participant::new(keys[1].clone(), 1, NET, 1, &a, &c).unwrap(),
        Participant::new(keys[2].clone(), 1, NET, 2, &a, &b).unwrap(),
    ];
    (nodes, participants)
}
type Worker = thread::JoinHandle<(Result<u32>, Vec<(Hash, u32)>)>;
fn serve(p: Participant, h: Projection) -> (SocketAddr, Worker) {
    let s = TcpListener::bind("127.0.0.1:0").unwrap();
    (
        s.local_addr().unwrap(),
        thread::spawn(move || {
            let mut events = vec![];
            let result = p.serve(h, s, &GO, |id, n| events.push((id, n)));
            (result, events)
        }),
    )
}
fn head() -> Projection {
    Projection::new(&[1., -1., 2., 2.], 2, &GO).unwrap()
}
#[test]
fn unanimous_agreement_only() {
    let (nodes, [client, a, b]) = trio();
    let (sa, ta) = serve(a.clone(), head());
    let (sb, tb) = serve(b.clone(), head());
    let mut s = Session::connect(client.clone(), head(), [sa, sb], &GO).unwrap();
    let mut out = [0.; 2];
    for _ in 0..2 {
        s.project(&[1., -1.], &mut out, &GO).unwrap();
        assert_eq!(out, [2., 0.])
    }
    let id = s.id();
    nodes[0].lock().unwrap().lock();
    assert_eq!(s.project(&[0., 0.], &mut out, &GO), Err(Locked));
    drop(s);
    for t in [ta, tb] {
        assert_eq!(t.join().unwrap(), (Ok(2), vec![(id, 0), (id, 1), (id, 2)]));
    }
    nodes[0]
        .lock()
        .unwrap()
        .unlock(b"only public test", 90)
        .unwrap();
    let (sa, ta) = serve(a, head());
    let (sb, tb) = serve(b, Projection::new(&[1., 1., 2., 2.], 2, &GO).unwrap());
    assert!(Session::connect(client, head(), [sa, sb], &GO).is_err());
    for t in [ta, tb] {
        let (result, events) = t.join().unwrap();
        assert!(result.is_err() && events.is_empty());
    }
    assert!(remaining(now().unwrap() - 1).is_err());
    assert!(remaining(now().unwrap() + SECONDS + 100).is_err());
}
#[test]
#[ignore = "set SORA_GGUF to a supported ChatML model"]
fn distributed_chat() {
    let (_nodes, [client, a, b]) = trio();
    let path = std::env::var_os("SORA_GGUF").unwrap();
    let mut model = chat::Chat::load(Path::new(&path), 4 * chat::GIB, &GO).unwrap();
    let h = || Projection::from_chat(&model, &GO).unwrap();
    let (sa, ta) = serve(a, h());
    let (sb, tb) = serve(b, h());
    let mut session = Session::connect(client, h(), [sa, sb], &GO).unwrap();
    let mut text = String::new();
    let answer = model
        .answer(
            "What is the capital of France?",
            24,
            &mut session.backend(&mut chat::Cpu, &GO),
            &GO,
            |s| text = s.to_string(),
        )
        .unwrap();
    let n = session.completed();
    eprintln!("{answer} generated / {n} shared projections: {text}");
    assert!(answer > 0 && n > 0 && !text.is_empty());
    drop(session);
    for t in [ta, tb] {
        assert_eq!(t.join().unwrap().0, Ok(n));
    }
}
