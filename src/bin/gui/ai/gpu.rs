//! OpenGL 4.3 compute on Windows' current display adapter. Each private WGL
//! context is created, used and destroyed on one background thread. No HWND,
//! GL object or function pointer is shared with the UI or another thread.
use super::{Dense, Model};
use std::{
    ffi::{CStr, c_void},
    mem::size_of_val,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::HWND,
        Graphics::{
            Gdi::{GetDC, HDC, ReleaseDC},
            OpenGL::*,
        },
        UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, WS_POPUP},
    },
    core::w,
};
type Result<T> = std::result::Result<T, &'static str>;

struct Context {
    window: HWND,
    dc: HDC,
    rc: HGLRC,
}
impl Drop for Context {
    fn drop(&mut self) {
        // The context is unshared. Deleting it also frees its shaders, program
        // and storage buffers, including after a partial initialization.
        unsafe {
            if !self.rc.is_null() {
                wglMakeCurrent(null_mut(), null_mut());
                wglDeleteContext(self.rc);
            }
            if !self.dc.is_null() {
                ReleaseDC(self.window, self.dc);
            }
            DestroyWindow(self.window);
        }
    }
}

// Only fixed OpenGL ABI signatures are loaded, from the current context.
// Windows drivers may return sentinel values for unsupported functions.
macro_rules! entry {
    ($name:ident, $signature:ty) => {{
        let ptr = wglGetProcAddress(concat!(stringify!($name), "\0").as_ptr()).ok_or("GL 4.3")?;
        if matches!(ptr as usize, 0..=3 | usize::MAX) {
            return Err("GL 4.3");
        }
        std::mem::transmute::<unsafe extern "system" fn() -> isize, $signature>(ptr)
    }};
}
macro_rules! bindings {
    ($($id:ident:$name:ident($($arg:ty),*) $(-> $out:ty)?),* $(,)?) => {
        struct Gl { $($id: unsafe extern "system" fn($($arg),*) $(->$out)?,)* }
        impl Gl {
            fn load() -> Result<Self> {
                // SAFETY: called with an active 4.3+ context on this thread.
                unsafe { Ok(Self { $($id:entry!($name,unsafe extern "system" fn($($arg),*) $(->$out)?),)* }) }
            }
        }
    }
}
bindings! {
    shader:glCreateShader(u32)->u32,
    source:glShaderSource(u32,i32,*const *const u8,*const i32),
    compile:glCompileShader(u32),
    compiled:glGetShaderiv(u32,u32,*mut i32),
    program:glCreateProgram()->u32,
    attach:glAttachShader(u32,u32),
    link:glLinkProgram(u32),
    linked:glGetProgramiv(u32,u32,*mut i32),
    activate:glUseProgram(u32),
    generate:glGenBuffers(i32,*mut u32),
    bind:glBindBuffer(u32,u32),
    data:glBufferData(u32,isize,*const c_void,u32),
    base:glBindBufferBase(u32,u32,u32),
    shape:glUniform4ui(i32,u32,u32,u32,u32),
    dispatch:glDispatchCompute(u32,u32,u32),
    barrier:glMemoryBarrier(u32),
    read:glGetBufferSubData(u32,isize,isize,*mut c_void),
}
const SSBO: u32 = 0x90D2;
const DYNAMIC_DRAW: u32 = 0x88E8;
const STORAGE_AND_BUFFER_UPDATE: u32 = 0x2000 | 0x0200;
const SOURCE: &str = include_str!("dense.comp");

pub(super) struct Gpu {
    _context: Context,
    gl: Gl,
    buffers: [u32; 7],
    pub(super) name: String,
}
impl Gpu {
    pub(super) fn open() -> Result<Self> {
        Self::program(SOURCE)
    }
    fn program(source: &str) -> Result<Self> {
        // SAFETY: the hidden window's DC remains live until Context::drop.
        // No GL calls after errors, all output buffers have the stated sizes.
        unsafe {
            let window = CreateWindowExW(
                0,
                w!("STATIC"),
                w!(""),
                WS_POPUP,
                0,
                0,
                1,
                1,
                null_mut(),
                null_mut(),
                null_mut(),
                null(),
            );
            if window.is_null() {
                return Err("WGL");
            }
            let mut ctx = Context {
                window,
                dc: GetDC(window),
                rc: null_mut(),
            };
            let desc = PIXELFORMATDESCRIPTOR {
                nSize: std::mem::size_of::<PIXELFORMATDESCRIPTOR>() as u16,
                nVersion: 1,
                dwFlags: PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL,
                iPixelType: PFD_TYPE_RGBA,
                cColorBits: 24,
                ..Default::default()
            };
            if ctx.dc.is_null() {
                return Err("DC");
            }
            let format = ChoosePixelFormat(ctx.dc, &desc);
            if format == 0 || SetPixelFormat(ctx.dc, format, &desc) == 0 {
                return Err("WGL");
            }
            ctx.rc = wglCreateContext(ctx.dc);
            if ctx.rc.is_null() || wglMakeCurrent(ctx.dc, ctx.rc) == 0 {
                return Err("WGL");
            }
            // Request a core profile when the bootstrap context is legacy.
            let (mut major, mut minor) = (0, 0);
            glGetIntegerv(0x821B, &mut major);
            glGetIntegerv(0x821C, &mut minor);
            if (major, minor) < (4, 3) {
                let create = entry!(
                    wglCreateContextAttribsARB,
                    unsafe extern "system" fn(HDC, HGLRC, *const i32) -> HGLRC
                );
                let rc = create(
                    ctx.dc,
                    null_mut(),
                    [0x2091, 4, 0x2092, 3, 0x9126, 1, 0].as_ptr(),
                );
                if rc.is_null() {
                    return Err("GL 4.3");
                }
                if wglMakeCurrent(ctx.dc, rc) == 0 {
                    wglDeleteContext(rc);
                    return Err("GL 4.3");
                }
                wglDeleteContext(ctx.rc);
                ctx.rc = rc;
            }
            let renderer = glGetString(GL_RENDERER);
            if renderer.is_null() {
                return Err("GL renderer");
            }
            let name = CStr::from_ptr(renderer.cast())
                .to_string_lossy()
                .chars()
                .take(100)
                .collect();
            let gl = Gl::load()?;
            let shader = (gl.shader)(0x91B9); // GL_COMPUTE_SHADER
            (gl.source)(shader, 1, &source.as_ptr(), &(source.len() as i32));
            (gl.compile)(shader);
            let mut ok = 0;
            (gl.compiled)(shader, 0x8B81, &mut ok);
            if ok != 1 {
                return Err("GLSL 430");
            }
            let program = (gl.program)();
            (gl.attach)(program, shader);
            (gl.link)(program);
            (gl.linked)(program, 0x8B82, &mut ok);
            if ok != 1 {
                return Err("GL link");
            }
            (gl.activate)(program);
            let mut buffers = [0; 7];
            (gl.generate)(7, buffers.as_mut_ptr());
            if glGetError() != GL_NO_ERROR || buffers.contains(&0) {
                return Err("GL init");
            }
            Ok(Self {
                _context: ctx,
                gl,
                buffers,
                name,
            })
        }
    }

    pub(super) fn software(&self) -> bool {
        let name = self.name.to_ascii_lowercase();
        [
            "llvmpipe",
            "softpipe",
            "swrast",
            "software",
            "swiftshader",
            "basic render",
            "gdi generic",
            "lavapipe",
            "warp",
        ]
        .iter()
        .any(|s| name.contains(s))
    }

    /// Upload only validated FP32 tensors. Preallocate the activation
    /// buffers; timed inference includes both dispatches and readback.
    fn upload(&mut self, tensors: &[&[f32]]) -> Result<()> {
        unsafe {
            for (&id, values) in self.buffers.iter().zip(tensors) {
                (self.gl.bind)(SSBO, id);
                (self.gl.data)(
                    SSBO,
                    size_of_val(*values) as isize,
                    values.as_ptr().cast(),
                    DYNAMIC_DRAW,
                );
            }
            if glGetError() != GL_NO_ERROR {
                return Err("GL upload");
            }
        }
        Ok(())
    }
    fn layer(&self, offset: usize, inputs: usize, width: usize, batch: usize, relu: bool) {
        unsafe {
            for i in 0..4 {
                (self.gl.base)(SSBO, i as u32, self.buffers[offset + i]);
            }
            (self.gl.shape)(0, inputs as u32, width as u32, batch as u32, relu as u32);
            (self.gl.dispatch)(width.div_ceil(8) as u32, batch.div_ceil(8) as u32, 1);
            (self.gl.barrier)(STORAGE_AND_BUFFER_UPDATE);
        }
    }
    fn download(&self, id: usize, dest: &mut [f32]) -> Result<()> {
        // glGetBufferSubData synchronizes the CPU with the completed dispatch.
        unsafe {
            (self.gl.bind)(SSBO, self.buffers[id]);
            (self.gl.read)(
                SSBO,
                0,
                size_of_val(dest) as isize,
                dest.as_mut_ptr().cast(),
            );
            if glGetError() != GL_NO_ERROR {
                return Err("GL readback");
            }
        }
        if dest.iter().all(|v| v.is_finite()) {
            Ok(())
        } else {
            Err("FP32")
        }
    }
    pub(super) fn infer(&mut self, model: &Model, x: &[f32; 4]) -> Result<[f32; 2]> {
        let h = model.hidden.bias.len();
        self.upload(&[
            x,
            &model.hidden.weights,
            &model.hidden.bias,
            &vec![0.; h],
            &model.output.weights,
            &model.output.bias,
            &[0.; 2],
        ])?;
        self.layer(0, 4, h, 1, true);
        self.layer(3, h, 2, 1, false);
        let mut result = [0.; 2];
        self.download(6, &mut result)?;
        Ok(result)
    }

    pub(super) fn matrix(&mut self, layer: &Dense, x: &[f32], dest: &mut [f32]) -> Result<()> {
        self.upload(&[x, &layer.weights, &layer.bias, dest])?;
        let n = layer.inputs;
        self.layer(0, n, n, n, false);
        self.download(3, dest)
    }
}

#[test]
#[ignore = "requires interactive Windows OpenGL 4.3 or a headless Wine/Mesa display"]
fn shader_parity() -> Result<()> {
    let mut gpu = Gpu::open()?;
    eprintln!("OpenGL renderer {} software={}", gpu.name, gpu.software());
    for bytes in super::WEIGHTS {
        let m = Model::parse(bytes).ok_or("weights")?;
        for i in 0..32 {
            let t = (i as f32 - 16.) / 16.;
            let x = [3. * t, t * t, -2. * t, 1. - t];
            super::check(gpu.infer(&m, &x)?, m.predict(&x))?;
        }
    }
    let m = super::Matrix::new();
    let mut expected = vec![0.; super::SIDE * super::SIDE];
    m.cpu(&mut expected, 1)?;
    let mut result = vec![0.; expected.len()];
    gpu.matrix(&m.layer, &m.x, &mut result)?;
    assert_eq!(result, expected);
    Ok(())
}

use sorachan::local_ai::chat::{Backend, Error, MIB};

fn kibibytes(raw: i32) -> Option<u64> {
    u64::try_from(raw).ok().filter(|n| *n > 0).map(|n| n * 1024)
}
#[test]
fn unavailable_gpu_counters() {
    assert_eq!(kibibytes(-1), None);
    assert_eq!(kibibytes(i32::MIN), None);
    assert_eq!(kibibytes(0), None);
    assert_eq!(kibibytes(2048), Some(2 * MIB));
}
impl Gpu {
    // Query the current GL adapter, never sum memory from unrelated adapters.
    // Both extensions report KiB. Unsupported enums return INVALID_ENUM.
    pub(super) fn vram(&self) -> Option<(u64, Option<u64>)> {
        let read = |key| {
            let mut values = [0i32; 4];
            unsafe {
                glGetIntegerv(key, values.as_mut_ptr());
                if glGetError() != GL_NO_ERROR {
                    return None;
                }
                kibibytes(values[0])
            }
        };
        if let Some(free) = read(0x9049) {
            // NVX CURRENT_AVAILABLE_VIDMEM
            return Some((free, read(0x9048)));
        }
        read(0x87FB).map(|free| (free, None)) // ATI VBO_FREE_MEMORY
    }
}
/// Persistent weight buffers, scoped to exactly one model and WGL context.
/// Limit rows per dispatch and bytes per SSBO below the GL 4.3 minima.
pub(crate) struct Projector {
    gpu: Gpu,
    weights: std::collections::HashMap<usize, Vec<u32>>,
}
impl Projector {
    fn new() -> Result<Self> {
        Ok(Self {
            gpu: Gpu::program(include_str!("chat.comp"))?,
            weights: Default::default(),
        })
    }
    pub(crate) fn open(params: u64) -> Result<Self> {
        let engine = Self::new()?;
        if engine.gpu.software() {
            return Err("software");
        }
        if let Some((available, _)) = engine.gpu.vram()
            && params * 4 + 128 * MIB > available / 4 * 3
        {
            return Err("VRAM");
        }
        Ok(engine)
    }
}
impl Backend for Projector {
    fn project(
        &mut self,
        id: usize,
        matrix: &[f32],
        input: &[f32],
        out: &mut [f32],
    ) -> std::result::Result<(), Error> {
        let n = input.len();
        if !(1..=65536).contains(&n)
            || out.is_empty()
            || n.checked_mul(out.len()) != Some(matrix.len())
        {
            return Err(Error::Compute);
        }
        let rows = ((16 * 1024 * 1024) / n).min(32768);
        let g = &self.gpu.gl;
        // SAFETY: private context is current. Chunks are whole rows, shape
        // and dispatch bounds match buffers. Readback targets live slices.
        unsafe {
            if let std::collections::hash_map::Entry::Vacant(slot) = self.weights.entry(id) {
                let mut ids = vec![0; out.len().div_ceil(rows)];
                (g.generate)(ids.len() as i32, ids.as_mut_ptr());
                if ids.contains(&0) || glGetError() != GL_NO_ERROR {
                    return Err(Error::Compute);
                }
                for (&name, data) in ids.iter().zip(matrix.chunks(rows * n)) {
                    (g.bind)(SSBO, name);
                    (g.data)(
                        SSBO,
                        size_of_val(data) as isize,
                        data.as_ptr().cast(),
                        0x88e4,
                    );
                    if glGetError() != GL_NO_ERROR {
                        return Err(Error::Compute);
                    }
                }
                slot.insert(ids);
            }
            let [x, y, ..] = self.gpu.buffers;
            (g.bind)(SSBO, x);
            (g.data)(
                SSBO,
                size_of_val(input) as isize,
                input.as_ptr().cast(),
                DYNAMIC_DRAW,
            );
            (g.base)(SSBO, 0, x);
            (g.bind)(SSBO, y);
            (g.data)(
                SSBO,
                (out.len().min(rows) * 4) as isize,
                null(),
                DYNAMIC_DRAW,
            );
            (g.base)(SSBO, 2, y);
            (g.shape)(0, n as u32, 0, 0, 0);
            for (&name, dest) in self.weights[&id].iter().zip(out.chunks_mut(rows)) {
                (g.base)(SSBO, 1, name);
                if glGetError() != GL_NO_ERROR {
                    return Err(Error::Compute);
                }
                (g.dispatch)(dest.len() as u32, 1, 1);
                (g.barrier)(STORAGE_AND_BUFFER_UPDATE);
                (g.bind)(SSBO, y);
                (g.read)(
                    SSBO,
                    0,
                    size_of_val(dest) as isize,
                    dest.as_mut_ptr().cast(),
                );
                if glGetError() != GL_NO_ERROR {
                    return Err(Error::Compute);
                }
            }
        }
        Ok(())
    }
}

#[test]
#[ignore = "needs OpenGL 4.3"]
fn chat_shader_parity() -> Result<()> {
    let mut engine = Projector::new()?;
    let _ = engine.gpu.vram();
    for (i, (cols, rows)) in [(896, 512), (71, 32799), (1536, 11800)]
        .into_iter()
        .enumerate()
    {
        let weights = (0..cols * rows)
            .map(|n| (n % 17) as f32 / 16. - 0.5)
            .collect::<Vec<_>>();
        let mut cpu = vec![0.; rows];
        let mut gpu = cpu.clone();
        for v in [0.25, -0.625] {
            let x = vec![v; cols];
            sorachan::local_ai::chat::Cpu
                .project(i, &weights, &x, &mut cpu)
                .map_err(|_| "CPU")?;
            engine
                .project(i, &weights, &x, &mut gpu)
                .map_err(|_| "GPU")?;
            assert_eq!(gpu, cpu);
        }
    }

    // Optional full-model test under a software renderer as well. Use a
    // fresh projector, since each object caches only one model's tensors.
    drop(engine);
    if let Some(path) = std::env::var_os("SORA_GL_GGUF") {
        use sorachan::local_ai::chat::{Chat, Cpu, GIB};
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut model = Chat::load(path.as_ref(), 4 * GIB, &stop).map_err(|_| "GGUF")?;
        let mut run = |backend: &mut dyn Backend| {
            let mut text = String::new();
            model.reset();
            model
                .answer("What is the capital of France?", 12, backend, &stop, |s| {
                    text = s.to_string()
                })
                .unwrap();
            text
        };
        let expected = run(&mut Cpu);
        let result = run(&mut Projector::new()?);
        eprintln!("ChatML CPU={expected:?} GL={result:?}");
        assert_eq!(expected, result);
    }
    Ok(())
}

#[cfg(feature = "daemon")]
mod pow {
    use super::*;
    use sorachan::paiq::compute::work::{self, Accelerator};

    // Encapsulate the fixed bindings. A GL program intended for chat or
    // another layer cannot be used as a consensus mining backend.
    struct Driver(Gpu);
    impl Accelerator for Driver {
        fn software(&self) -> bool {
            self.0.software()
        }
        fn run(&mut self, x: &[[f32; 4]], y: &mut [[f32; 2]]) -> bool {
            if x.is_empty() || x.len() != y.len() || x.len() > work::MAX_ROWS {
                return false;
            }
            self.dispatch(x, work::parameters(), y.as_flattened_mut(), x.len())
        }
        fn dense(&mut self, x: &[[f32; 4]], w: &[f32], out: &mut [[f32; 4]]) -> bool {
            let n = out.len();
            if !(1..=4096).contains(&n)
                || !(1..=896).contains(&x.len())
                || w.len() == 450
                || x.len() * n != w.len()
            {
                return false;
            }
            self.dispatch(x, w, out.as_flattened_mut(), n)
        }
    }
    impl Driver {
        fn dispatch(&mut self, x: &[[f32; 4]], w: &[f32], y: &mut [f32], rows: usize) -> bool {
            let gpu = &mut self.0;
            if gpu.upload(&[x.as_flattened(), w, y]).is_err() {
                return false;
            }
            // SAFETY: one workgroup per row. The fixed protocol shader uses
            // the three validated SSBOs bound to this thread's GL context.
            unsafe {
                for i in 0..3 {
                    (gpu.gl.base)(SSBO, i, gpu.buffers[i as usize]);
                }
                (gpu.gl.dispatch)(rows as u32, 1, 1);
                (gpu.gl.barrier)(STORAGE_AND_BUFFER_UPDATE);
            }
            gpu.download(2, y).is_ok()
        }
    }
    pub(crate) fn open() -> Option<Box<dyn Accelerator>> {
        Some(Box::new(Driver(Gpu::program(work::SHADER).ok()?)))
    }
    #[test]
    #[ignore = "requires OpenGL 4.3 or a headless Wine/Mesa display"]
    fn exact_ai_pow() {
        let mut gpu = open().expect("AI PoW shader");
        eprintln!("WGL software={}", gpu.software());
        assert!(work::self_test(gpu.as_mut()));
        assert!(sorachan::paiq::compute::gguf::self_test(gpu.as_mut()));
    }
}
#[cfg(feature = "daemon")]
pub(crate) use pow::open as mining_device;
