# 1. أنشئ المشروع وضع الملفات في أماكنها
cargo new rust-force --lib
# ثم انسخ الملفات أعلاه إلى المواضع الصحيحة

# 2. التصريف
cargo build

# 3. تشغيل الاختبارات
cargo test

# 4. تجربة الأوامر
cargo run -- contract --file src/gate.rs
cargo run -- compress --file src/gate.rs < candidate.rs