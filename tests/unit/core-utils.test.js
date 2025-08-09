const { 
  isBuffer, 
  isString, 
  ensureBuffer,
  secureRandom,
  measurePerformance
} = require('./../../src/js/core/utils');
const { logger } = require('./../../src/js/core/utils');
const ErrorManager = require('./../../src/js/managers/error-manager');

describe('Core Utilities', () => {
  test('isBuffer should correctly identify buffers', () => {
    expect(isBuffer(Buffer.from('test'))).toBe(true);
    expect(isBuffer('test')).toBe(false);
    expect(isBuffer(123)).toBe(false);
    expect(isBuffer(null)).toBe(false);
  });

  test('isString should correctly identify strings', () => {
    expect(isString('test')).toBe(true);
    expect(isString(Buffer.from('test'))).toBe(false);
    expect(isString(123)).toBe(false);
    expect(isString(null)).toBe(false);
  });

  test('ensureBuffer should convert strings to buffers', () => {
    const buffer = ensureBuffer('hello', 'string');
    expect(isBuffer(buffer)).toBe(true);
    expect(buffer.toString()).toBe('hello');
  });

  test('ensureBuffer should handle base64 input', () => {
    const base64 = Buffer.from('hello').toString('base64');
    const buffer = ensureBuffer(base64, 'base64');
    expect(isBuffer(buffer)).toBe(true);
    expect(buffer.toString()).toBe('hello');
  });

  test('ensureBuffer should throw on invalid input type', () => {
    expect(() => ensureBuffer('hello', 'invalid')).toThrow(ErrorManager.CryptoOperationError);
  });

  test('secureRandom should generate random bytes', () => {
    const random = secureRandom(32);
    expect(random.length).toBe(64); // 32 bytes in hex
    const randomBuffer = secureRandom(16, 'buffer');
    expect(randomBuffer.length).toBe(16);
  });

  test('measurePerformance should measure function execution time', () => {
    const mockFn = () => {
      let sum = 0;
      for (let i = 0; i < 1000000; i++) {
        sum += i;
      }
      return sum;
    };
    
    const result = measurePerformance(mockFn);
    expect(typeof result.duration).toBe('number');
    expect(result.duration).toBeGreaterThan(0);
    expect(result.result).toBe(499999500000);
  });

  test('logger should respect log levels', () => {
    const consoleSpy = jest.spyOn(console, 'error').mockImplementation();
    logger.setLevel('error');
    logger.debug('Test debug');
    logger.info('Test info');
    logger.warn('Test warn');
    logger.error('Test error');
    expect(consoleSpy).toHaveBeenCalledTimes(1);
    consoleSpy.mockRestore();
  });
});