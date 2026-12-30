// Only accept a whole number of equally sized sets of indices.
export function randomIndex(size) {
  if (!Number.isSafeInteger(size) || size < 1 || size > 2 ** 32) {
    throw new RangeError("Invalid random index range.");
  }
  const limit = 2 ** 32 - (2 ** 32 % size);
  const value = new Uint32Array(1);
  do {
    crypto.getRandomValues(value);
  } while (value[0] >= limit);
  return value[0] % size;
}
