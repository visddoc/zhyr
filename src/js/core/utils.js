const crypto = require('crypto');
const util = require('util');
const ErrorManager = require('../managers/error-manager');

// Supported algorithms
const algorithms = {
  ENCRYPTION: ['aes-256-cbc', 'aes-192-cbc', 'aes-128-cbc', 'chacha20', 'base64'],
  HASH: ['sha256', 'sha512', 'sha3-256', 'sha3-512', 'md5'],
  KEY_TYPES: ['rsa', 'ec', 'ed25519']
};

// Advanced logger with log levels
const logger = {
  logLevel: process.env.LOG_LEVEL || 'info',
  
  setLevel(level) {
    const validLevels = ['error', 'warn', 'info', 'debug'];
    if (!validLevels.includes(level)) {
      throw new ErrorManager.CryptoConfigError(`Invalid log level: ${level}`);
    }
    this.logLevel = level;
  },
  
  error(message, error) {
    if (['error', 'warn', 'info', 'debug'].includes(this.logLevel)) {
      console.error(`[ERROR] ${message}`, error || '');
    }
  },
  
  warn(message) {
    if (['warn', 'info', 'debug'].includes(this.logLevel)) {
      console.warn(`[WARN] ${message}`);
    }
  },
  
  info(message) {
    if (['info', 'debug'].includes(this.logLevel)) {
      console.info(`[INFO] ${message}`);
    }
  },
  
  debug(message, data) {
    if (this.logLevel === 'debug') {
      console.debug(`[DEBUG] ${message}`, data || '');
    }
  }
};

// Buffer type checking
function isBuffer(value) {
  return Buffer.isBuffer(value);
}

function isString(value) {
  return typeof value === 'string';
}

// Advanced buffer conversion
function ensureBuffer(input, inputType = 'auto') {
  try {
    if (isBuffer(input)) return input;
    
    if (inputType === 'auto') {
      if (isString(input)) return Buffer.from(input, 'utf8');
      throw new Error('Cannot automatically detect input type');
    }
    
    if (inputType === 'string' || inputType === 'utf8') {
      return Buffer.from(input, 'utf8');
    }
    
    if (inputType === 'base64') {
      return Buffer.from(input, 'base64');
    }
    
    if (inputType === 'hex') {
      return Buffer.from(input, 'hex');
    }
    
    if (inputType === 'binary') {
      return Buffer.from(input, 'binary');
    }
    
    if (inputType === 'arraybuffer') {
      return Buffer.from(input);
    }
    
    throw new Error(`Unsupported input type: ${inputType}`);
  } catch (error) {
    throw new ErrorManager.CryptoOperationError(`Invalid input conversion: ${error.message}`);
  }
}

// Performance metrics
function measurePerformance(fn, ...args) {
  const start = process.hrtime.bigint();
  const result = fn(...args);
  const end = process.hrtime.bigint();
  const duration = Number(end - start) / 1e6; // milliseconds
  
  return {
    result,
    duration
  };
}

// Secure random generator
function secureRandom(length, encoding = 'hex') {
  const buffer = crypto.randomBytes(length);
  return encoding === 'buffer' ? buffer : buffer.toString(encoding);
}

// Deep merge for configuration objects
function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (source[key] instanceof Object && !Array.isArray(source[key])) {
      target[key] = deepMerge(target[key] || {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

module.exports = {
  algorithms,
  logger,
  isBuffer,
  isString,
  ensureBuffer,
  measurePerformance,
  secureRandom,
  deepMerge
};