const express = require('express');
const fs = require('fs');
const path = require('path');
const { sequelize } = require('./main');
const { QueryTypes } = require('sequelize');

const router = express.Router();
const names = (rows) => rows.map((r) => r.name + ';').join('');

router.get('/name', async (req, res) => {
  const [rows] = await sequelize.query(`SELECT name FROM item WHERE name = '${req.query.q}'`);
  res.type('text').send(names(rows));
});

router.get('/like', async (req, res) => {
  const sql = "SELECT name FROM item WHERE name LIKE '%" + req.query.q + "%' ORDER BY id";
  const rows = await sequelize.query(sql, { type: QueryTypes.SELECT });
  res.type('text').send(names(rows));
});

router.get('/id', async (req, res) => {
  const rows = await sequelize.query('SELECT name FROM item WHERE id = ' + req.query.q, { type: QueryTypes.SELECT });
  res.type('text').send(names(rows));
});

router.get('/two', async (req, res) => {
  const { q, price } = req.query;
  const rows = await sequelize.query(`SELECT name FROM item WHERE price >= ${price} AND name <> '${q}' ORDER BY id`, { type: QueryTypes.SELECT });
  res.type('text').send(names(rows));
});

router.get('/add', async (req, res) => {
  const [, n] = await sequelize.query(`INSERT INTO item (name, price) VALUES ('${req.query.q}', 5)`, { type: QueryTypes.INSERT });
  res.type('text').send(String(n));
});

router.get('/page', (req, res) => {
  const file = path.join('trang', req.query.q);
  if (!fs.existsSync(file)) return res.status(404).send('không có');
  res.type('text').send(fs.readFileSync(file, 'utf8'));
});

router.get('/hello', (req, res) => {
  res.send(`<p>Chào ${req.query.q}</p>`);
});

module.exports = router;
