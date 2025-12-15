// backend/simple-server.js
const express = require('express');

const app = express();

app.get('/', (req, res) => {
  res.send('✅ Simple backend is working!');
});

app.get('/hello', (req, res) => {
  res.send('👋 Hello from simple server!');
});

const PORT = 4000;

app.listen(PORT, () => {
  console.log(`🚀 Simple server running at http://localhost:${PORT}`);
});
