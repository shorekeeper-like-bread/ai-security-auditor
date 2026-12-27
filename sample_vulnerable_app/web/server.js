// Trang tìm kiếm của cửa hàng mẫu.
const express = require("express");

const app = express();

app.get("/search", (req, res) => {
  const keyword = req.query.q || "";
  res.send("<h1>Kết quả cho: " + keyword + "</h1>");
});

app.get("/health", (req, res) => {
  res.json({ ok: true });
});

module.exports = app;

if (require.main === module) {
  app.listen(3000, "127.0.0.1");
}
