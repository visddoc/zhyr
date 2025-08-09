require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { logger, deepMerge } = require('../core/utils');
const ErrorManager = require('./error-manager');

class ConfigManager {
  constructor(customConfig = {}) {
    this.config = this.loadEnvironment();
    this.config = deepMerge(this.config, customConfig);
    
    if (this.config.DEBUG) {
      logger.info('Configuration manager initialized');
      logger.debug('Loaded configuration:', this.config);
    }
  }
  
  loadEnvironment() {
    const envConfig = {
      API_KEY: process.env.API_KEY,
      MASTER_KEY: process.env.MASTER_KEY,
      USER_NAME: process.env.USER_NAME,
      SALT: process.env.SALT,
      DEFAULT_ALGORITHM: process.env.DEFAULT_ALGORITHM || 'aes-256-cbc',
      DEFAULT_HASH_ALGORITHM: process.env.DEFAULT_HASH_ALGORITHM || 'sha256',
      PBKDF2_ITERATIONS: parseInt(process.env.PBKDF2_ITERATIONS) || 100000,
      DEBUG: process.env.DEBUG === 'true',
      LOG_LEVEL: process.env.LOG_LEVEL || 'info'
    };
    
    // Set logger level from config
    logger.setLevel(envConfig.LOG_LEVEL);
    
    return envConfig;
  }

  get(key) {
    if (!(key in this.config)) {
      logger.warn(`Configuration key not found: ${key}`);
      return undefined;
    }
    return this.config[key];
  }
  
  getAll() {
    return { ...this.config };
  }

  set(key, value) {
    this.config[key] = value;
    if (key === 'LOG_LEVEL') {
      logger.setLevel(value);
    }
    if (this.config.DEBUG) {
      logger.debug(`Config set: ${key} = ${value}`);
    }
  }

  loadFromFile(filePath) {
    try {
      const fullPath = path.resolve(filePath);
      if (!fs.existsSync(fullPath)) {
        throw new ErrorManager.CryptoConfigError(`Config file not found: ${fullPath}`);
      }
      
      const fileContent = fs.readFileSync(fullPath, 'utf8');
      const envConfig = {};
      
      fileContent.split('\n').forEach(line => {
        const [key, value] = line.split('=');
        if (key) {
          envConfig[key.trim()] = value ? value.trim() : '';
        }
      });
      
      this.config = deepMerge(this.config, envConfig);
      
      if (this.config.DEBUG) {
        logger.info(`Loaded configuration from: ${fullPath}`);
        logger.debug('Merged configuration:', this.config);
      }
    } catch (error) {
      logger.error('Failed to load config file', error);
      throw new ErrorManager.CryptoConfigError(`Failed to load config file: ${error.message}`);
    }
  }
}

module.exports = ConfigManager;