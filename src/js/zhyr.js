const CryptoEngine = require('./core/crypto-engine');
const PasswordManager = require('./managers/password-manager');
const ConfigManager = require('./managers/config-manager');
const KeyManager = require('./managers/key-manager');
const { startServer } = require('./api/api-server');
const { algorithms, logger } = require('./core/utils');
const ErrorManager = require('./managers/error-manager');

class CryptoSecureJS {
  constructor(config = {}) {
    this.config = new ConfigManager(config);
    this.crypto = new CryptoEngine(this.config);
    this.passwords = new PasswordManager();
    this.keys = new KeyManager(this.config);
    this.algorithms = algorithms;
    this.logger = logger;
    this.errors = ErrorManager;
    
    if (this.config.get('DEBUG')) {
      logger.info('CryptoSecureJS initialized in debug mode');
      logger.debug('Configuration:', this.config.getAll());
    }
  }

  async encrypt(data, options = {}) {
    try {
      if (this.config.get('DEBUG')) {
        this.logger.debug(`Encrypting data with options: ${JSON.stringify(options)}`);
      }
      return await this.crypto.encrypt(data, options);
    } catch (error) {
      this.logger.error('Encryption failed', error);
      throw error;
    }
  }

  async decrypt(data, options = {}) {
    try {
      if (this.config.get('DEBUG')) {
        this.logger.debug(`Decrypting data with options: ${JSON.stringify(options)}`);
      }
      return await this.crypto.decrypt(data, options);
    } catch (error) {
      this.logger.error('Decryption failed', error);
      throw error;
    }
  }

  async hash(data, algorithm, options = {}) {
    try {
      if (this.config.get('DEBUG')) {
        this.logger.debug(`Hashing data with algorithm: ${algorithm}`);
      }
      return await this.crypto.hash(data, algorithm, options);
    } catch (error) {
      this.logger.error('Hashing failed', error);
      throw error;
    }
  }

  generatePassword(length = 16, options = {}) {
    const password = this.passwords.generate(length, options);
    if (this.config.get('DEBUG')) {
      this.logger.debug(`Generated password: ${password}`);
    }
    return password;
  }

  async generateKeyPair(type = 'rsa', options = {}) {
    try {
      const keyPair = await this.keys.generateKeyPair(type, options);
      if (this.config.get('DEBUG')) {
        this.logger.debug(`Generated ${type} key pair`);
      }
      return keyPair;
    } catch (error) {
      this.logger.error('Key pair generation failed', error);
      throw error;
    }
  }

  startAPIServer(port = 3000) {
    return startServer(port, this);
  }
}

const cryptoInstance = new CryptoSecureJS();
module.exports = {
  CryptoSecureJS,
  crypto: cryptoInstance,
  algorithms,
  errors: ErrorManager
};