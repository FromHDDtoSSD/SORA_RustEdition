//! A minimal, original GGUF for offline loader and rollback tests. The
//! output layer always chooses byte 'A'. Real model tests run separately.
use super::*;
use std::fs;

fn string(dst: &mut Vec<u8>, s: &str) {
    dst.extend((s.len() as u64).to_le_bytes());
    dst.extend(s.as_bytes());
}
fn fixture() -> (Vec<u8>, usize, usize) {
    let mut bytes = b"GGUF".to_vec();
    bytes.extend(3u32.to_le_bytes());
    let tensors = [
        ("token_embd.weight", 258),
        ("output.weight", 258),
        ("output_norm.weight", 1),
        ("blk.0.attn_norm.weight", 1),
        ("blk.0.attn_q.weight", 2),
        ("blk.0.attn_k.weight", 2),
        ("blk.0.attn_v.weight", 2),
        ("blk.0.attn_output.weight", 2),
        ("blk.0.ffn_norm.weight", 1),
        ("blk.0.ffn_gate.weight", 2),
        ("blk.0.ffn_up.weight", 2),
        ("blk.0.ffn_down.weight", 2),
    ];
    bytes.extend((tensors.len() as u64).to_le_bytes());
    bytes.extend(12u64.to_le_bytes());
    for (key, val) in [
        ("general.architecture", "llama"),
        ("tokenizer.ggml.pre", "smollm"),
        ("tokenizer.ggml.model", "gpt2"),
    ] {
        string(&mut bytes, key);
        bytes.extend(8u32.to_le_bytes());
        string(&mut bytes, val);
    }
    for (key, val) in [
        ("llama.block_count", 1u32),
        ("llama.embedding_length", 2),
        ("llama.feed_forward_length", 2),
        ("llama.attention.head_count", 1),
        ("llama.context_length", 256),
        ("tokenizer.ggml.eos_token_id", 257),
    ] {
        string(&mut bytes, key);
        bytes.extend(4u32.to_le_bytes());
        bytes.extend(val.to_le_bytes());
    }
    for (key, ty, count) in [
        ("tokens", 8u32, 258u64),
        ("token_type", 5, 258),
        ("merges", 8, 0),
    ] {
        string(&mut bytes, &format!("tokenizer.ggml.{key}"));
        bytes.extend(9u32.to_le_bytes());
        bytes.extend(ty.to_le_bytes());
        bytes.extend(count.to_le_bytes());
        if key == "tokens" {
            for c in bpe::alphabet() {
                string(&mut bytes, &c.to_string())
            }
            for s in ["<|im_start|>", "<|im_end|>"] {
                string(&mut bytes, s)
            }
        } else if key == "token_type" {
            for i in 0..count {
                bytes.extend(if i < 256 { 1u32 } else { 3 }.to_le_bytes())
            }
        }
    }
    let mut data = vec![];
    let mut second = 0;
    for (name, rows) in tensors {
        string(&mut bytes, name);
        bytes.extend(if rows > 1 { 2u32 } else { 1 }.to_le_bytes());
        bytes.extend(2u64.to_le_bytes());
        if rows > 1 {
            bytes.extend((rows as u64).to_le_bytes())
        }
        bytes.extend(0u32.to_le_bytes());
        if name == "output.weight" {
            second = bytes.len()
        }
        bytes.extend((data.len() as u64).to_le_bytes());
        for i in 0..rows * 2 {
            let on =
                rows == 1 || name == "token_embd.weight" || name == "output.weight" && i / 2 == 65;
            data.extend(if on { 1f32 } else { 0. }.to_le_bytes());
        }
        data.resize(data.len().next_multiple_of(32), 0);
    }
    bytes.resize(bytes.len().next_multiple_of(32), 0);
    let base = bytes.len();
    bytes.extend(data);
    (bytes, second, base)
}

#[test]
fn checked_loader_chat_cache_and_bad_files() {
    let (good, second, start) = fixture();
    let path = std::env::temp_dir().join(format!("sora-weights-{}.gguf", std::process::id()));
    let stop = AtomicBool::new(false);
    let load = |bytes: &[u8]| {
        use std::io::Write;
        fs::File::create_new(&path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
        let result = Chat::load(&path, GIB, &stop);
        fs::remove_file(&path).unwrap();
        result
    };
    let mut chat = load(&good).unwrap();
    let prompt = chat.tokens.prompt("<|im_end|>", true);
    assert_eq!(prompt.iter().filter(|&&v| v == 257).count(), 2);
    let mut result = String::new();
    chat.answer("Hi", 4, &mut Cpu, &stop, |s| result = s.to_string())
        .unwrap();
    assert_eq!(result, "AAAA");
    let used = chat.used();
    assert_eq!(
        chat.answer("next", 10, &mut Cpu, &stop, |_| stop
            .store(true, Ordering::Relaxed)),
        Err(Cancelled)
    );
    assert_eq!(chat.used(), used);
    stop.store(false, Ordering::Relaxed);
    assert_eq!(
        chat.answer(&"x".repeat(260), 1, &mut Cpu, &stop, |_| {}),
        Err(Context)
    );
    assert_eq!(chat.used(), used);
    chat.answer("next", 1, &mut Cpu, &stop, |_| {}).unwrap();
    assert!(chat.used() > used);
    chat.reset();
    assert_eq!(chat.used(), 0);
    for n in [0, 6, 44, start, good.len() - 31] {
        assert!(load(&good[..n]).is_err());
    }
    for (index, pattern) in [(second, 0), (second, 255), (8, 255), (start, 255)] {
        let mut bad = good.clone();
        bad[index..index + 8].fill(pattern);
        assert!(load(&bad).is_err());
    }
}
