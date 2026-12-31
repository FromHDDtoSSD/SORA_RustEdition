//! EGL 1.5 / GL 4.3. One private pbuffer and context, owned by the mining
//! thread. No shader, buffer size, model or device pointer comes from a peer.
use sorachan::paiq::compute::work::{self, Accelerator};
use std::{
    ffi::{CStr, c_void},
    mem::size_of_val,
    ptr::{null, null_mut},
};

type Handle = *mut c_void;
#[link(name = "libEGL.so.1", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn eglGetDisplay(id: Handle) -> Handle;
    fn eglGetPlatformDisplay(kind: u32, id: Handle, attr: *const isize) -> Handle;
    fn eglInitialize(d: Handle, major: *mut i32, minor: *mut i32) -> u32;
    fn eglTerminate(d: Handle) -> u32;
    fn eglBindAPI(api: u32) -> u32;
    fn eglChooseConfig(
        d: Handle,
        attr: *const i32,
        config: *mut Handle,
        n: i32,
        num: *mut i32,
    ) -> u32;
    fn eglCreateContext(d: Handle, c: Handle, share: Handle, attr: *const i32) -> Handle;
    fn eglCreatePbufferSurface(d: Handle, c: Handle, attr: *const i32) -> Handle;
    fn eglMakeCurrent(d: Handle, draw: Handle, read: Handle, ctx: Handle) -> u32;
    fn eglDestroySurface(d: Handle, s: Handle) -> u32;
    fn eglDestroyContext(d: Handle, ctx: Handle) -> u32;
}
#[link(name = "libOpenGL.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn glGetError() -> u32;
    fn glGetString(attr: u32) -> *const i8;
    fn glCreateShader(kind: u32) -> u32;
    fn glShaderSource(id: u32, n: i32, code: *const *const u8, len: *const i32);
    fn glCompileShader(id: u32);
    fn glGetShaderiv(id: u32, attr: u32, value: *mut i32);
    fn glCreateProgram() -> u32;
    fn glAttachShader(program: u32, shader: u32);
    fn glLinkProgram(program: u32);
    fn glGetProgramiv(program: u32, attr: u32, value: *mut i32);
    fn glUseProgram(id: u32);
    fn glGenBuffers(count: i32, ids: *mut u32);
    fn glBindBuffer(kind: u32, id: u32);
    fn glBufferData(kind: u32, len: isize, src: *const c_void, usage: u32);
    fn glBindBufferBase(kind: u32, index: u32, id: u32);
    fn glDispatchCompute(rows: u32, y: u32, z: u32);
    fn glMemoryBarrier(mask: u32);
    fn glGetBufferSubData(kind: u32, offset: isize, len: isize, out: *mut c_void);
}
struct Context {
    display: Handle,
    surface: Handle,
    context: Handle,
    buffers: [u32; 3],
    software: bool,
}
impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: Only initialized EGL handles are retained and the GL
        // context owns all GL allocations, including partial compilation.
        unsafe {
            let d = self.display;
            eglMakeCurrent(d, null_mut(), null_mut(), null_mut());
            if !self.context.is_null() {
                eglDestroyContext(d, self.context);
            }
            if !self.surface.is_null() {
                eglDestroySurface(d, self.surface);
            }
            eglTerminate(d);
        }
    }
}
fn start(headless: bool) -> Option<Context> {
    // SAFETY: No native window is used. Every attribute array is terminated
    // by EGL_NONE. The caller keeps the context current on this thread.
    unsafe {
        let d = if headless {
            eglGetPlatformDisplay(0x31dd, null_mut(), null())
        } else {
            eglGetDisplay(null_mut())
        };
        if d.is_null() || eglInitialize(d, null_mut(), null_mut()) == 0 {
            return None;
        }
        let mut g = Context {
            display: d,
            surface: null_mut(),
            context: null_mut(),
            buffers: [0; 3],
            software: false,
        };
        let mut cfg = null_mut();
        let mut count = 0;
        let attr = [0x3033, 1, 0x3040, 8, 0x3038]; // pbuffer, OpenGL
        if eglBindAPI(0x30a2) == 0
            || eglChooseConfig(d, attr.as_ptr(), &mut cfg, 1, &mut count) == 0
            || count != 1
        {
            return None;
        }
        g.surface = eglCreatePbufferSurface(d, cfg, [0x3057, 1, 0x3056, 1, 0x3038].as_ptr());
        g.context = eglCreateContext(d, cfg, null_mut(), [0x3098, 4, 0x30fb, 3, 0x3038].as_ptr());
        if g.context.is_null()
            || g.surface.is_null()
            || eglMakeCurrent(d, g.surface, g.surface, g.context) == 0
        {
            return None;
        }
        let renderer = glGetString(0x1f01);
        if renderer.is_null() {
            return None;
        }
        let name = CStr::from_ptr(renderer).to_string_lossy();
        g.software = work::software_renderer(&name);
        eprintln!("L2 FP32 OpenGL renderer: {name}, software={}", g.software);
        let shader = glCreateShader(0x91b9);
        glShaderSource(
            shader,
            1,
            &work::SHADER.as_ptr(),
            &(work::SHADER.len() as i32),
        );
        glCompileShader(shader);
        let mut ok = 0;
        glGetShaderiv(shader, 0x8b81, &mut ok);
        if ok != 1 {
            return None;
        }
        let program = glCreateProgram();
        glAttachShader(program, shader);
        glLinkProgram(program);
        glGetProgramiv(program, 0x8b82, &mut ok);
        if ok != 1 {
            return None;
        }
        glUseProgram(program);
        glGenBuffers(3, g.buffers.as_mut_ptr());
        if glGetError() != 0 || g.buffers.contains(&0) {
            return None;
        }
        Some(g)
    }
}
pub(super) fn open() -> Option<Box<dyn Accelerator>> {
    let ctx = start(false).or_else(|| start(true))?;
    Some(Box::new(ctx))
}
impl Accelerator for Context {
    fn software(&self) -> bool {
        self.software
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
impl Context {
    fn dispatch(&mut self, x: &[[f32; 4]], w: &[f32], y: &mut [f32], rows: usize) -> bool {
        const SSBO: u32 = 0x90d2;
        // SAFETY: All three tightly packed std430 arrays have exactly the
        // dimensions expected by the embedded shader. The read is bounded
        // by the allocated result slice, and synchronous before returning.
        unsafe {
            for (i, v) in [x.as_flattened(), w, y].iter().enumerate() {
                glBindBuffer(SSBO, self.buffers[i]);
                glBufferData(SSBO, size_of_val(*v) as isize, v.as_ptr().cast(), 0x88e8);
                glBindBufferBase(SSBO, i as u32, self.buffers[i]);
            }
            if glGetError() != 0 {
                return false;
            }
            glDispatchCompute(rows as u32, 1, 1);
            glMemoryBarrier(0x2000 | 0x0200);
            glBindBuffer(SSBO, self.buffers[2]);
            glGetBufferSubData(SSBO, 0, size_of_val(y) as isize, y.as_mut_ptr().cast());
            glGetError() == 0
        }
    }
}
#[test]
#[ignore = "requires EGL 1.5 and OpenGL 4.3"]
fn exact_public_batch() {
    let mut device = open().expect("EGL context");
    assert!(work::self_test(device.as_mut()));
    assert!(sorachan::paiq::compute::gguf::self_test(device.as_mut()));
}
