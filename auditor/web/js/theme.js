// Chạy trước khi vẽ trang để không nháy sai màu. Không phải module vì phải chạy ngay.
try {
  document.querySelector('meta[name="color-scheme"]').content = localStorage.getItem("color-scheme") ?? "light dark";
} catch { /* trình duyệt chặn localStorage: theo Windows */ }
