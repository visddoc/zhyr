// src/managers/error-manager.js
class CryptoError extends Error {
  constructor(message, code) {
    super(message);
    this.name = this.constructor.name;
    this.code = code || 'CRYPTO_ERROR';
    Error.captureStackTrace(this, this.constructor);
  }
}

class CryptoKeyError extends CryptoError {
  constructor(message) {
    super(message, 'CRYPTO_KEY_ERROR');
  }
}

class CryptoAlgorithmError extends CryptoError {
  constructor(message) {
    super(message, 'CRYPTO_ALGORITHM_ERROR');
  }
}

class CryptoOperationError extends CryptoError {
  constructor(message) {
    super(message, 'CRYPTO_OPERATION_ERROR');
  }
}

class CryptoConfigError extends CryptoError {
  constructor(message) {
    super(message, 'CRYPTO_CONFIG_ERROR');
  }
}

module.exports = {
  CryptoError,
  CryptoKeyError,
  CryptoAlgorithmError,
  CryptoOperationError,
  CryptoConfigError
};