// Every page loads js/currency.js before its own scripts; this gives the
// scripts under test the same BanCurrency, showing dollars.
import { readFileSync } from 'fs';
import { join } from 'path';

const source = readFileSync(join(import.meta.dir, '..', 'js', 'currency.js'), 'utf8');
new Function('window', source)(globalThis);
