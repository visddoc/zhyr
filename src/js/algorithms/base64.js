const { ensureBuffer, logger } = require('../core/utils');
const ErrorManager = require('../managers/error-manager');

class Base64 {
  static encrypt(data, outputType = 'base64') {
    try {
      const bufferData = ensureBuffer(data);
      const base64Data = bufferData.toString('base64');
      
      if (outputType === 'base64') return base64Data;
      if (outputType === 'buffer') return Buffer.from(base64Data, 'utf8');
      if (outputType === 'hex') return Buffer.from(base64Data, 'utf8').toString('hex');
      
      throw new ErrorManager.CryptoConfigError(`Unsupported output type: ${outputType}`);
    } catch (error) {
      logger.error('Base64 encoding failed', error);
      throw new ErrorManager.CryptoOperationError(`Base64 encoding failed: ${error.message}`);
    }
  }

  static decrypt(data, outputType = 'buffer') {
    try {
      const bufferData = ensureBuffer(data);
      const decoded = Buffer.from(bufferData.toString('utf8'), 'base64');
      
      if (outputType === 'buffer') return decoded;
      if (outputType === 'string') return decoded.toString('utf8');
      if (outputType === 'hex') return decoded.toString('hex');
      
      throw new ErrorManager.CryptoConfigError(`Unsupported output type: ${outputType}`);
    } catch (error) {
      logger.error('Base64 decoding failed', error);
      throw new ErrorManager.CryptoOperationError(`Base64 decoding failed: ${error.message}`);
    }
  }
}

module.exports = Base64;