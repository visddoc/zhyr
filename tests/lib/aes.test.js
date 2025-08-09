const AES = require('./../../src/js/algorithms/aes');

// Mock config object biar nggak ribet setup .env
const mockConfig = {
  get: (key) => {
    const values = {
      MASTER_KEY: 'super-secret-password',
      SALT: 'random-salt-value',
      PBKDF2_ITERATIONS: 100000
    };
    return values[key];
  }
};

(async () => {
  try {
    const originalText = 'Halo dunia, ini tes AES!';

    // Enkripsi
    const encrypted = await AES.encrypt(originalText, {
      config: mockConfig,
      outputType: 'base64'
    });
    console.log('Encrypted:', encrypted);

    // Dekripsi
    const decrypted = await AES.decrypt(encrypted, {
      config: mockConfig,
      outputType: 'string'
    });
    console.log('Decrypted:', decrypted);

    // Cek hasil
    if (decrypted === originalText) {
      console.log('✅ AES Berhasil');
    } else {
      console.log('❌ AES Gagal');
    }
  } catch (err) {
    console.error('Error:', err);
  }
})();
