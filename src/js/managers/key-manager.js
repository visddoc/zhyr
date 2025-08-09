const crypto = require('crypto');
const { promisify } = require('util');
const generateKeyPair = promisify(crypto.generateKeyPair);
const ErrorManager = require('./error-manager');
const { logger } = require('../core/utils');

class KeyManager {
  constructor(configManager) {
    this.config = configManager;
  }

  async generateKeyPair(type = 'rsa', options = {}) {
    try {
      const keyOptions = {
        modulusLength: options.modulusLength || 4096,
        publicKeyEncoding: {
          type: 'spki',
          format: 'pem'
        },
        privateKeyEncoding: {
          type: 'pkcs8',
          format: 'pem',
          cipher: options.cipher || 'aes-256-cbc',
          passphrase: options.passphrase || this.config.get('MASTER_KEY')
        }
      };

      switch (type.toLowerCase()) {
        case 'rsa':
          return await generateKeyPair('rsa', keyOptions);
        
        case 'ec':
          return await generateKeyPair('ec', {
            namedCurve: options.curve || 'secp521r1',
            ...keyOptions
          });
          
        case 'ed25519':
          return await generateKeyPair('ed25519', keyOptions);
          
        default:
          throw new ErrorManager.CryptoAlgorithmError(`Unsupported key type: ${type}`);
      }
    } catch (error) {
      logger.error('Key pair generation failed', error);
      throw new ErrorManager.CryptoKeyError(`Key generation failed: ${error.message}`);
    }
  }

  async deriveKey(password, salt, iterations, keyLength, digest) {
    try {
      const derivedKey = await new Promise((resolve, reject) => {
        crypto.pbkdf2(
          password, 
          salt, 
          iterations, 
          keyLength, 
          digest,
          (err, derivedKey) => {
            if (err) reject(err);
            else resolve(derivedKey);
          }
        );
      });
      
      return derivedKey;
    } catch (error) {
      logger.error('Key derivation failed', error);
      throw new ErrorManager.CryptoKeyError(`Key derivation failed: ${error.message}`);
    }
  }
}

module.exports = KeyManager;