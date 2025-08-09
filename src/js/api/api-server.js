// src/api/api-server.js
const express = require('express');
const bodyParser = require('body-parser');
const ErrorManager = require('../managers/error-manager');

function startServer(port, cryptoInstance) {
  const app = express();
  app.use(bodyParser.json({ limit: '10mb' }));
  
  // Middleware untuk API Key
  app.use((req, res, next) => {
    const apiKey = req.headers['x-api-key'] || req.query.apiKey;
    const validKey = cryptoInstance.config.get('API_KEY');
    
    if (!validKey) return next();
    if (!apiKey || apiKey !== validKey) {
      return res.status(401).json({ 
        error: 'Invalid API key' 
      });
    }
    next();
  });

  // Endpoint enkripsi
  app.post('/encrypt', async (req, res) => {
    try {
      const { data, options } = req.body;
      if (!data) {
        return res.status(400).json({ error: 'Missing data parameter' });
      }
      
      const result = await cryptoInstance.encrypt(data, options || {});
      res.json({ encrypted: result });
    } catch (error) {
      res.status(500).json({ error: error.message });
    }
  });

  // Endpoint dekripsi
  app.post('/decrypt', async (req, res) => {
    try {
      const { data, options } = req.body;
      if (!data) {
        return res.status(400).json({ error: 'Missing data parameter' });
      }
      
      const result = await cryptoInstance.decrypt(data, options || {});
      res.json({ decrypted: result });
    } catch (error) {
      res.status(500).json({ error: error.message });
    }
  });

  // Endpoint generate password
  app.get('/password', (req, res) => {
    try {
      const length = parseInt(req.query.length) || 16;
      const options = {
        numbers: req.query.numbers !== 'false',
        symbols: req.query.symbols !== 'false',
        uppercase: req.query.uppercase !== 'false',
        lowercase: req.query.lowercase !== 'false',
        excludeSimilar: req.query.excludeSimilar !== 'false'
      };
      
      const password = cryptoInstance.generatePassword(length, options);
      res.json({ password });
    } catch (error) {
      res.status(500).json({ error: error.message });
    }
  });

  return app.listen(port, () => {
    console.log(`CryptoSecureJS API server running on port ${port}`);
  });
}

module.exports = { startServer };