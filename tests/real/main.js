const express = require('express');
const { DatabaseSync } = require('node:sqlite');
const { Sequelize } = require('sequelize');

// Sequelize thật, SQLite thật có sẵn trong Node: lớp này chỉ đổi lời gọi kiểu gói sqlite3 sang node:sqlite, khỏi phải tải file nhị phân.
class Database {
  constructor(file, mode, done) {
    this.filename = file;
    this.db = new DatabaseSync(file);
    setImmediate(done, null);
  }
  serialize(work) { work(); }
  close(done) { this.db.close(); if (done) done(null); }
  start(method, sql, params, done) {
    if (typeof params === 'function') [params, done] = [[], params];
    let result, error = null, self = {};
    try {
      const st = this.db.prepare(sql);
      const args = Array.isArray(params) ? params : params ? [params] : [];
      result = method === 'all' ? st.all(...args) : st.run(...args);
      if (method === 'run') self = { lastID: Number(result.lastInsertRowid), changes: Number(result.changes) };
    } catch (e) { error = e; }
    if (done) setImmediate(() => done.call(self, error, result));
    return this;
  }
  run(sql, params, done) { return this.start('run', sql, params, done); }
  all(sql, params, done) { return this.start('all', sql, params, done); }
}

exports.sequelize = new Sequelize({ dialect: 'sqlite', dialectModule: { Database, OPEN_READWRITE: 2, OPEN_CREATE: 4 }, logging: false });

(async () => {
  await exports.sequelize.query('CREATE TABLE item (id INTEGER PRIMARY KEY, name TEXT, price INTEGER)');
  await exports.sequelize.query("INSERT INTO item (name, price) VALUES ('an', 1), ('o''neil', 2), ('Bánh mì', 3)");
  const app = express();
  app.use('/shop', require('./shop'));
  app.use((err, req, res, next) => res.status(err.status || 500).send('lỗi'));
  const server = app.listen(0, '127.0.0.1', () => console.log('PORT ' + server.address().port));
})();
