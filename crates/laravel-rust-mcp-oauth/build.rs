//! Rebuild when a migration file is added or removed: `migrations!` reads the directory while the macro
//! expands, and Cargo doesn't track the directory itself (laravel/rust-framework#891).

fn main() {
    println!("cargo:rerun-if-changed=database/migrations");
}
