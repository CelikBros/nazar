// Prevents an extra Windows release console; do not remove. / Windows sürümünde ek konsolu engeller; kaldırmayın.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    nazar_lib::run()
}
