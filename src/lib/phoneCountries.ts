/**
 * International Phone Country Directory, Auto-Correction, Formatting & Regex Validation Engine
 *
 * Pure Web/TS module (zero external dependencies) shared across frontend UI,
 * Node.js Express dev server, and Cloudflare Workers production runtime.
 *
 * Handles:
 *  - Local numbers with trunk prefixes (e.g. Indonesian `0812-3456-7890` -> `+6281234567890`,
 *    UK `07911 123456` -> `+447911123456`, RU `8 (912) 345-67-89` -> `+79123456789`)
 *  - Parenthesized area codes & international trunk notation (e.g. US `+1 (415) 555-2671`,
 *    `1 (415) 555-2671`, `(415) 555-2671`, UK `+44 (0) 7911 123456`, DE `+49 (0) 151 23456789`,
 *    ID `(021) 555-1234`)
 *  - International `+` and `00` exit prefixes with automatic longest-match country detection
 *  - Per-country regex validation + ITU-T E.164 fallback for unlisted territories
 */

export type PhoneFormatStyle = 'hyphen' | 'space' | 'paren-area';

export interface PhoneCountry {
  iso2: string;
  name: { id: string; en: string };
  flag: string;
  dialCode: string; // Digits only, e.g. '62', '1', '44'
  trunkPrefix?: string; // National trunk prefix to strip (e.g. '0', or '8' for RU/KZ)
  minLen: number; // Minimum national significant digits (excluding dial code & trunk prefix)
  maxLen: number; // Maximum national significant digits
  nationalRegex: RegExp;
  example: string;
  formatGroups: number[];
  formatStyle: PhoneFormatStyle;
  priority?: number; // Higher wins when two countries share a dialCode (e.g. US over CA for +1)
}

export const DEFAULT_PHONE_COUNTRY_ISO2 = 'ID';

export const PHONE_COUNTRIES: readonly PhoneCountry[] = [
  {
    iso2: 'ID',
    name: { id: 'Indonesia', en: 'Indonesia' },
    flag: '🇮🇩',
    dialCode: '62',
    trunkPrefix: '0',
    minLen: 8,
    maxLen: 13,
    nationalRegex: /^(?:8[1-9][0-9]{7,11}|[2-79][0-9]{7,9})$/,
    example: '812-3456-7890',
    formatGroups: [3, 4, 4, 2],
    formatStyle: 'hyphen',
    priority: 10,
  },
  {
    iso2: 'US',
    name: { id: 'Amerika Serikat', en: 'United States' },
    flag: '🇺🇸',
    dialCode: '1',
    minLen: 10,
    maxLen: 10,
    nationalRegex: /^[2-9][0-9]{2}[2-9][0-9]{6}$/,
    example: '(415) 555-2671',
    formatGroups: [3, 3, 4],
    formatStyle: 'paren-area',
    priority: 10,
  },
  {
    iso2: 'SG',
    name: { id: 'Singapura', en: 'Singapore' },
    flag: '🇸🇬',
    dialCode: '65',
    minLen: 8,
    maxLen: 8,
    nationalRegex: /^[3689][0-9]{7}$/,
    example: '8123 4567',
    formatGroups: [4, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'MY',
    name: { id: 'Malaysia', en: 'Malaysia' },
    flag: '🇲🇾',
    dialCode: '60',
    trunkPrefix: '0',
    minLen: 8,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{7,9}$/,
    example: '12-345-6789',
    formatGroups: [2, 3, 5],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'AU',
    name: { id: 'Australia', en: 'Australia' },
    flag: '🇦🇺',
    dialCode: '61',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[2-9][0-9]{8}$/,
    example: '412 345 678',
    formatGroups: [3, 3, 3],
    formatStyle: 'space',
    priority: 10,
  },
  {
    iso2: 'GB',
    name: { id: 'Britania Raya', en: 'United Kingdom' },
    flag: '🇬🇧',
    dialCode: '44',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{8,9}$/,
    example: '7911 123456',
    formatGroups: [4, 6],
    formatStyle: 'space',
    priority: 10,
  },
  {
    iso2: 'JP',
    name: { id: 'Jepang', en: 'Japan' },
    flag: '🇯🇵',
    dialCode: '81',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{8,9}$/,
    example: '90-1234-5678',
    formatGroups: [2, 4, 4],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'KR',
    name: { id: 'Korea Selatan', en: 'South Korea' },
    flag: '🇰🇷',
    dialCode: '82',
    trunkPrefix: '0',
    minLen: 8,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{7,9}$/,
    example: '10-1234-5678',
    formatGroups: [2, 4, 4],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'CA',
    name: { id: 'Kanada', en: 'Canada' },
    flag: '🇨🇦',
    dialCode: '1',
    minLen: 10,
    maxLen: 10,
    nationalRegex: /^[2-9][0-9]{2}[2-9][0-9]{6}$/,
    example: '(416) 555-0199',
    formatGroups: [3, 3, 4],
    formatStyle: 'paren-area',
    priority: 5,
  },
  {
    iso2: 'DE',
    name: { id: 'Jerman', en: 'Germany' },
    flag: '🇩🇪',
    dialCode: '49',
    trunkPrefix: '0',
    minLen: 7,
    maxLen: 12,
    nationalRegex: /^[1-9][0-9]{6,11}$/,
    example: '151 23456789',
    formatGroups: [3, 4, 5],
    formatStyle: 'space',
  },
  {
    iso2: 'FR',
    name: { id: 'Prancis', en: 'France' },
    flag: '🇫🇷',
    dialCode: '33',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{8}$/,
    example: '6 12 34 56 78',
    formatGroups: [1, 2, 2, 2, 2],
    formatStyle: 'space',
  },
  {
    iso2: 'NL',
    name: { id: 'Belanda', en: 'Netherlands' },
    flag: '🇳🇱',
    dialCode: '31',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{8}$/,
    example: '6 12345678',
    formatGroups: [1, 8],
    formatStyle: 'space',
  },
  {
    iso2: 'RU',
    name: { id: 'Rusia', en: 'Russia' },
    flag: '🇷🇺',
    dialCode: '7',
    trunkPrefix: '8',
    minLen: 10,
    maxLen: 10,
    nationalRegex: /^[3489][0-9]{9}$/,
    example: '(912) 345-67-89',
    formatGroups: [3, 3, 2, 2],
    formatStyle: 'paren-area',
    priority: 10,
  },
  {
    iso2: 'TH',
    name: { id: 'Thailand', en: 'Thailand' },
    flag: '🇹🇭',
    dialCode: '66',
    trunkPrefix: '0',
    minLen: 8,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{7,8}$/,
    example: '81-234-5678',
    formatGroups: [2, 3, 4],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'PH',
    name: { id: 'Filipina', en: 'Philippines' },
    flag: '🇵🇭',
    dialCode: '63',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{8,9}$/,
    example: '917-123-4567',
    formatGroups: [3, 3, 4],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'VN',
    name: { id: 'Vietnam', en: 'Vietnam' },
    flag: '🇻🇳',
    dialCode: '84',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{8,9}$/,
    example: '91-234-5678',
    formatGroups: [2, 3, 4],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'BN',
    name: { id: 'Brunei Darussalam', en: 'Brunei' },
    flag: '🇧🇳',
    dialCode: '673',
    minLen: 7,
    maxLen: 7,
    nationalRegex: /^[2-8][0-9]{6}$/,
    example: '712 3456',
    formatGroups: [3, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'TL',
    name: { id: 'Timor Leste', en: 'Timor-Leste' },
    flag: '🇹🇱',
    dialCode: '670',
    minLen: 7,
    maxLen: 8,
    nationalRegex: /^[2-9][0-9]{6,7}$/,
    example: '7712 3456',
    formatGroups: [4, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'KH',
    name: { id: 'Kamboja', en: 'Cambodia' },
    flag: '🇰🇭',
    dialCode: '855',
    trunkPrefix: '0',
    minLen: 8,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{7,8}$/,
    example: '12 345 678',
    formatGroups: [2, 3, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'LA',
    name: { id: 'Laos', en: 'Laos' },
    flag: '🇱🇦',
    dialCode: '856',
    trunkPrefix: '0',
    minLen: 8,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{7,9}$/,
    example: '20 5512 3456',
    formatGroups: [2, 4, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'MM',
    name: { id: 'Myanmar', en: 'Myanmar' },
    flag: '🇲🇲',
    dialCode: '95',
    trunkPrefix: '0',
    minLen: 7,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{6,9}$/,
    example: '9 212 3456',
    formatGroups: [1, 3, 6],
    formatStyle: 'space',
  },
  {
    iso2: 'HK',
    name: { id: 'Hong Kong', en: 'Hong Kong' },
    flag: '🇭🇰',
    dialCode: '852',
    minLen: 8,
    maxLen: 8,
    nationalRegex: /^[2-9][0-9]{7}$/,
    example: '5123 4567',
    formatGroups: [4, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'TW',
    name: { id: 'Taiwan', en: 'Taiwan' },
    flag: '🇹🇼',
    dialCode: '886',
    trunkPrefix: '0',
    minLen: 8,
    maxLen: 9,
    nationalRegex: /^[2-9][0-9]{7,8}$/,
    example: '912-345-678',
    formatGroups: [3, 3, 3],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'CN',
    name: { id: 'Tiongkok', en: 'China' },
    flag: '🇨🇳',
    dialCode: '86',
    trunkPrefix: '0',
    minLen: 10,
    maxLen: 11,
    nationalRegex: /^1[3-9][0-9]{9}$|^[2-9][0-9]{9,10}$/,
    example: '138-0013-8000',
    formatGroups: [3, 4, 4],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'IN',
    name: { id: 'India', en: 'India' },
    flag: '🇮🇳',
    dialCode: '91',
    trunkPrefix: '0',
    minLen: 10,
    maxLen: 10,
    nationalRegex: /^[2-9][0-9]{9}$/,
    example: '98765-43210',
    formatGroups: [5, 5],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'PK',
    name: { id: 'Pakistan', en: 'Pakistan' },
    flag: '🇵🇰',
    dialCode: '92',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{8,9}$/,
    example: '300-1234567',
    formatGroups: [3, 7],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'BD',
    name: { id: 'Bangladesh', en: 'Bangladesh' },
    flag: '🇧🇩',
    dialCode: '880',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{8,9}$/,
    example: '1712-345678',
    formatGroups: [4, 6],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'SA',
    name: { id: 'Arab Saudi', en: 'Saudi Arabia' },
    flag: '🇸🇦',
    dialCode: '966',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{8}$/,
    example: '50 123 4567',
    formatGroups: [2, 3, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'AE',
    name: { id: 'Uni Emirat Arab', en: 'United Arab Emirates' },
    flag: '🇦🇪',
    dialCode: '971',
    trunkPrefix: '0',
    minLen: 8,
    maxLen: 9,
    nationalRegex: /^[2-9][0-9]{7,8}$/,
    example: '50 123 4567',
    formatGroups: [2, 3, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'QA',
    name: { id: 'Qatar', en: 'Qatar' },
    flag: '🇶🇦',
    dialCode: '974',
    minLen: 8,
    maxLen: 8,
    nationalRegex: /^[2-9][0-9]{7}$/,
    example: '3312 3456',
    formatGroups: [4, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'TR',
    name: { id: 'Turki', en: 'Turkey' },
    flag: '🇹🇷',
    dialCode: '90',
    trunkPrefix: '0',
    minLen: 10,
    maxLen: 10,
    nationalRegex: /^[2-9][0-9]{9}$/,
    example: '(532) 123-45-67',
    formatGroups: [3, 3, 2, 2],
    formatStyle: 'paren-area',
  },
  {
    iso2: 'EG',
    name: { id: 'Mesir', en: 'Egypt' },
    flag: '🇪🇬',
    dialCode: '20',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{8,9}$/,
    example: '10 1234 5678',
    formatGroups: [2, 4, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'ES',
    name: { id: 'Spanyol', en: 'Spain' },
    flag: '🇪🇸',
    dialCode: '34',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[6-9][0-9]{8}$/,
    example: '612 34 56 78',
    formatGroups: [3, 2, 2, 2],
    formatStyle: 'space',
  },
  {
    iso2: 'IT',
    name: { id: 'Italia', en: 'Italy' },
    flag: '🇮🇹',
    dialCode: '39',
    // Italy keeps leading 0 on landlines!
    minLen: 6,
    maxLen: 11,
    nationalRegex: /^[0-9]{6,11}$/,
    example: '312 345 6789',
    formatGroups: [3, 3, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'PT',
    name: { id: 'Portugal', en: 'Portugal' },
    flag: '🇵🇹',
    dialCode: '351',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[2-9][0-9]{8}$/,
    example: '912 345 678',
    formatGroups: [3, 3, 3],
    formatStyle: 'space',
  },
  {
    iso2: 'CH',
    name: { id: 'Swiss', en: 'Switzerland' },
    flag: '🇨🇭',
    dialCode: '41',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{8}$/,
    example: '78 123 45 67',
    formatGroups: [2, 3, 2, 2],
    formatStyle: 'space',
  },
  {
    iso2: 'AT',
    name: { id: 'Austria', en: 'Austria' },
    flag: '🇦🇹',
    dialCode: '43',
    trunkPrefix: '0',
    minLen: 7,
    maxLen: 12,
    nationalRegex: /^[1-9][0-9]{6,11}$/,
    example: '664 1234567',
    formatGroups: [3, 7],
    formatStyle: 'space',
  },
  {
    iso2: 'BE',
    name: { id: 'Belgia', en: 'Belgium' },
    flag: '🇧🇪',
    dialCode: '32',
    trunkPrefix: '0',
    minLen: 8,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{7,8}$/,
    example: '470 12 34 56',
    formatGroups: [3, 2, 2, 2],
    formatStyle: 'space',
  },
  {
    iso2: 'SE',
    name: { id: 'Swedia', en: 'Sweden' },
    flag: '🇸🇪',
    dialCode: '46',
    trunkPrefix: '0',
    minLen: 7,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{6,9}$/,
    example: '70-123-45-67',
    formatGroups: [2, 3, 2, 2],
    formatStyle: 'hyphen',
  },
  {
    iso2: 'NO',
    name: { id: 'Norwegia', en: 'Norway' },
    flag: '🇳🇴',
    dialCode: '47',
    minLen: 8,
    maxLen: 8,
    nationalRegex: /^[2-9][0-9]{7}$/,
    example: '412 34 567',
    formatGroups: [3, 2, 3],
    formatStyle: 'space',
  },
  {
    iso2: 'DK',
    name: { id: 'Denmark', en: 'Denmark' },
    flag: '🇩🇰',
    dialCode: '45',
    minLen: 8,
    maxLen: 8,
    nationalRegex: /^[2-9][0-9]{7}$/,
    example: '20 12 34 56',
    formatGroups: [2, 2, 2, 2],
    formatStyle: 'space',
  },
  {
    iso2: 'FI',
    name: { id: 'Finlandia', en: 'Finland' },
    flag: '🇫🇮',
    dialCode: '358',
    trunkPrefix: '0',
    minLen: 7,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{6,9}$/,
    example: '41 2345678',
    formatGroups: [2, 7],
    formatStyle: 'space',
  },
  {
    iso2: 'PL',
    name: { id: 'Polandia', en: 'Poland' },
    flag: '🇵🇱',
    dialCode: '48',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{8}$/,
    example: '512 345 678',
    formatGroups: [3, 3, 3],
    formatStyle: 'space',
  },
  {
    iso2: 'UA',
    name: { id: 'Ukraina', en: 'Ukraine' },
    flag: '🇺🇦',
    dialCode: '380',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{8}$/,
    example: '(50) 123-45-67',
    formatGroups: [2, 3, 2, 2],
    formatStyle: 'paren-area',
  },
  {
    iso2: 'KZ',
    name: { id: 'Kazakhstan', en: 'Kazakhstan' },
    flag: '🇰🇿',
    dialCode: '7',
    trunkPrefix: '8',
    minLen: 10,
    maxLen: 10,
    nationalRegex: /^[67][0-9]{9}$/,
    example: '(701) 123-45-67',
    formatGroups: [3, 3, 2, 2],
    formatStyle: 'paren-area',
    priority: 5,
  },
  {
    iso2: 'IE',
    name: { id: 'Irlandia', en: 'Ireland' },
    flag: '🇮🇪',
    dialCode: '353',
    trunkPrefix: '0',
    minLen: 7,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{6,8}$/,
    example: '85 123 4567',
    formatGroups: [2, 3, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'NZ',
    name: { id: 'Selandia Baru', en: 'New Zealand' },
    flag: '🇳🇿',
    dialCode: '64',
    trunkPrefix: '0',
    minLen: 8,
    maxLen: 10,
    nationalRegex: /^[2-9][0-9]{7,9}$/,
    example: '21 123 4567',
    formatGroups: [2, 3, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'BR',
    name: { id: 'Brasil', en: 'Brazil' },
    flag: '🇧🇷',
    dialCode: '55',
    trunkPrefix: '0',
    minLen: 10,
    maxLen: 11,
    nationalRegex: /^[1-9]{2}[0-9]{8,9}$/,
    example: '(11) 91234-5678',
    formatGroups: [2, 5, 4],
    formatStyle: 'paren-area',
  },
  {
    iso2: 'MX',
    name: { id: 'Meksiko', en: 'Mexico' },
    flag: '🇲🇽',
    dialCode: '52',
    minLen: 10,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{9}$/,
    example: '(55) 1234-5678',
    formatGroups: [2, 4, 4],
    formatStyle: 'paren-area',
  },
  {
    iso2: 'AR',
    name: { id: 'Argentina', en: 'Argentina' },
    flag: '🇦🇷',
    dialCode: '54',
    trunkPrefix: '0',
    minLen: 10,
    maxLen: 11,
    nationalRegex: /^[1-9][0-9]{9,10}$/,
    example: '9 11 2345-6789',
    formatGroups: [1, 2, 4, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'CO',
    name: { id: 'Kolombia', en: 'Colombia' },
    flag: '🇨🇴',
    dialCode: '57',
    minLen: 10,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{9}$/,
    example: '(300) 123-4567',
    formatGroups: [3, 3, 4],
    formatStyle: 'paren-area',
  },
  {
    iso2: 'CL',
    name: { id: 'Chili', en: 'Chile' },
    flag: '🇨🇱',
    dialCode: '56',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[2-9][0-9]{8}$/,
    example: '9 1234 5678',
    formatGroups: [1, 4, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'ZA',
    name: { id: 'Afrika Selatan', en: 'South Africa' },
    flag: '🇿🇦',
    dialCode: '27',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{8}$/,
    example: '71 123 4567',
    formatGroups: [2, 3, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'NG',
    name: { id: 'Nigeria', en: 'Nigeria' },
    flag: '🇳🇬',
    dialCode: '234',
    trunkPrefix: '0',
    minLen: 10,
    maxLen: 10,
    nationalRegex: /^[1-9][0-9]{9}$/,
    example: '802 123 4567',
    formatGroups: [3, 3, 4],
    formatStyle: 'space',
  },
  {
    iso2: 'KE',
    name: { id: 'Kenya', en: 'Kenya' },
    flag: '🇰🇪',
    dialCode: '254',
    trunkPrefix: '0',
    minLen: 9,
    maxLen: 9,
    nationalRegex: /^[1-9][0-9]{8}$/,
    example: '712 345678',
    formatGroups: [3, 6],
    formatStyle: 'space',
  },
] as const;

const COUNTRY_BY_ISO2 = new Map<string, PhoneCountry>(
  PHONE_COUNTRIES.map((c) => [c.iso2.toUpperCase(), c])
);

// Pre-sorted longest dialCode first, then highest priority, for unambiguous prefix matching
const COUNTRIES_BY_DIAL_DESC = [...PHONE_COUNTRIES].sort((a, b) => {
  if (b.dialCode.length !== a.dialCode.length) {
    return b.dialCode.length - a.dialCode.length;
  }
  return (b.priority ?? 0) - (a.priority ?? 0);
});

export function getPhoneCountryByIso2(iso2: string | null | undefined): PhoneCountry {
  if (iso2) {
    const found = COUNTRY_BY_ISO2.get(iso2.trim().toUpperCase());
    if (found) return found;
  }
  return PHONE_COUNTRIES[0]; // ID (+62)
}

/**
 * Matches the best country for an international digits string (without leading `+`).
 * If `preferredIso2` shares the same dialCode (e.g. CA vs US for +1, KZ vs RU for +7),
 * preserves the user's selected country unless national digits uniquely identify another.
 */
export function matchCountryByInternationalDigits(
  digitsWithoutPlus: string,
  preferredIso2?: string
): PhoneCountry | null {
  const preferred = preferredIso2 ? COUNTRY_BY_ISO2.get(preferredIso2.toUpperCase()) : undefined;

  // Check if preferred country matches the longest possible dial code at the start
  let bestMatch: PhoneCountry | null = null;
  for (const country of COUNTRIES_BY_DIAL_DESC) {
    if (digitsWithoutPlus.startsWith(country.dialCode)) {
      bestMatch = country;
      break;
    }
  }
  if (!bestMatch) return null;

  // If preferred shares the exact same dialCode length & value, keep preferred (e.g. CA for +1)
  if (preferred && preferred.dialCode === bestMatch.dialCode) {
    return preferred;
  }

  // Disambiguate RU vs KZ on +7 when digits start with 70/77/6x (Kazakhstan)
  if (bestMatch.dialCode === '7' && digitsWithoutPlus.length >= 2) {
    const afterDial = digitsWithoutPlus.slice(1);
    if (afterDial.startsWith('6') || afterDial.startsWith('7')) {
      const kz = COUNTRY_BY_ISO2.get('KZ');
      if (kz) return kz;
    }
  }

  return bestMatch;
}

/**
 * Formats national digits (without dial code or trunk prefix) according to the country's visual style.
 * E.g. US `4155552671` -> `(415) 555-2671`; ID `81234567890` -> `812-3456-7890`.
 */
export function formatNationalDigits(nationalDigits: string, country: PhoneCountry): string {
  const clean = nationalDigits.replace(/[^0-9]/g, '');
  if (!clean) return '';

  const groups = country.formatGroups;
  const parts: string[] = [];
  let cursor = 0;

  for (let i = 0; i < groups.length && cursor < clean.length; i += 1) {
    const size = groups[i];
    parts.push(clean.slice(cursor, cursor + size));
    cursor += size;
  }
  if (cursor < clean.length) {
    parts.push(clean.slice(cursor));
  }

  if (country.formatStyle === 'paren-area') {
    if (parts.length === 1) {
      return parts[0].length === groups[0] ? `(${parts[0]})` : parts[0];
    }
    const [area, ...rest] = parts;
    return `(${area}) ${rest.join('-')}`;
  }

  const sep = country.formatStyle === 'hyphen' ? '-' : ' ';
  return parts.join(sep);
}

/**
 * Checks if a raw phone string contains disallowed non-phone characters (like letters or `@`).
 * Permits digits, `+`, whitespace, `-`, `.`, `(`, `)`, and Unicode formatting/directional marks.
 */
function hasInvalidPhoneChars(raw: string): boolean {
  const stripped = raw.replace(/[\u200E\u200F\u202A-\u202E\u00A0]/g, '').trim();
  if (!stripped) return false;
  // Reject letters, emails, slashes, or unexpected punctuation
  return /[^0-9+\s().-]/.test(stripped);
}

/**
 * Strips a country's national trunk prefix (e.g. `0` in `0812...` or `(0) 7911...`, `8` in RU `8912...`).
 * In interactive typing mode (`preserveSingleTrunk: true`), keeps a lone `"0"` while the user
 * hasn't typed the second digit yet, and immediately auto-corrects `"08..."` -> `"8..."`.
 */
function stripTrunkPrefix(
  digits: string,
  country: PhoneCountry,
  options?: { preserveSingleTrunk?: boolean }
): string {
  if (!country.trunkPrefix) return digits;
  const trunk = country.trunkPrefix;

  if (digits.startsWith(trunk)) {
    if (options?.preserveSingleTrunk && digits === trunk) {
      return digits;
    }
    // Strip leading trunk prefix (for RU/KZ `8`, only strip when total digits >= 11 so `8` landline isn't lost mid-typing unless 11 digits)
    if (trunk === '8') {
      if (digits.length > country.minLen) {
        return digits.slice(1);
      }
      return digits;
    }
    // Standard trunk `'0'` (ID, MY, GB, DE, FR, AU, JP, KR, etc.): strip leading 0(s) once followed by another digit
    if (digits.length > 1) {
      return digits.replace(/^0+/, '');
    }
  }
  return digits;
}

export interface ParsedPhoneResult {
  valid: boolean;
  country: PhoneCountry;
  countryDetected: boolean;
  nationalDigits: string;
  formattedNational: string;
  formattedInternational: string;
  e164: string;
  reason?: 'EMPTY' | 'INVALID_CHARS' | 'TOO_SHORT' | 'TOO_LONG' | 'INVALID_FORMAT';
}

/**
 * Core smart parser used by both the interactive `PhoneNumberInput` component (as-you-type / paste)
 * and backend/shared `validatePhoneNumber()`.
 */
export function parsePhoneNumber(
  raw: string,
  selectedIso2: string = DEFAULT_PHONE_COUNTRY_ISO2,
  options?: { interactive?: boolean }
): ParsedPhoneResult {
  const defaultCountry = getPhoneCountryByIso2(selectedIso2);
  const cleanedRaw = raw.replace(/[\u200E\u200F\u202A-\u202E\u00A0]/g, '').trim();

  if (!cleanedRaw) {
    return {
      valid: false,
      country: defaultCountry,
      countryDetected: false,
      nationalDigits: '',
      formattedNational: '',
      formattedInternational: '',
      e164: '',
      reason: 'EMPTY',
    };
  }

  if (hasInvalidPhoneChars(cleanedRaw)) {
    return {
      valid: false,
      country: defaultCountry,
      countryDetected: false,
      nationalDigits: '',
      formattedNational: cleanedRaw,
      formattedInternational: '',
      e164: '',
      reason: 'INVALID_CHARS',
    };
  }

  // Case 1: Explicit international format (`+...` or `00...`)
  const isPlusIntl = cleanedRaw.startsWith('+');
  const isDoubleZeroIntl = !isPlusIntl && /^00[1-9]/.test(cleanedRaw.replace(/[\s().-]/g, ''));

  if (isPlusIntl || isDoubleZeroIntl) {
    // Handle parenthesized trunk notation like `+44 (0) 7911 123456` or `+49 (0) 151 23456789`
    const normalizedIntlStr = isDoubleZeroIntl
      ? cleanedRaw.replace(/^00/, '+')
      : cleanedRaw;
    const withoutParenZero = normalizedIntlStr.replace(/\(\s*0\s*\)/g, '');
    const allDigits = withoutParenZero.replace(/[^0-9]/g, '');

    if (!allDigits) {
      return {
        valid: false,
        country: defaultCountry,
        countryDetected: false,
        nationalDigits: '',
        formattedNational: '',
        formattedInternational: '',
        e164: '',
        reason: 'TOO_SHORT',
      };
    }

    const matchedCountry = matchCountryByInternationalDigits(allDigits, defaultCountry.iso2);

    if (matchedCountry) {
      let national = allDigits.slice(matchedCountry.dialCode.length);
      // Also strip unparenthesized trunk zero after country code like `+62 0812-3456-7890`
      if (matchedCountry.trunkPrefix === '0' && national.startsWith('0')) {
        national = national.replace(/^0+/, '');
      }
      const formattedNational = formatNationalDigits(national, matchedCountry);
      const e164 = national ? `+${matchedCountry.dialCode}${national}` : '';

      if (national.length < matchedCountry.minLen) {
        return {
          valid: false,
          country: matchedCountry,
          countryDetected: true,
          nationalDigits: national,
          formattedNational,
          formattedInternational: e164 ? `+${matchedCountry.dialCode} ${formattedNational}` : '',
          e164,
          reason: 'TOO_SHORT',
        };
      }
      if (national.length > matchedCountry.maxLen) {
        return {
          valid: false,
          country: matchedCountry,
          countryDetected: true,
          nationalDigits: national,
          formattedNational,
          formattedInternational: e164 ? `+${matchedCountry.dialCode} ${formattedNational}` : '',
          e164,
          reason: 'TOO_LONG',
        };
      }

      const valid =
        matchedCountry.nationalRegex.test(national) &&
        e164.length >= 8 &&
        e164.length <= 16; // '+' + max 15 E.164 digits

      return {
        valid,
        country: matchedCountry,
        countryDetected: true,
        nationalDigits: national,
        formattedNational,
        formattedInternational: `+${matchedCountry.dialCode} ${formattedNational}`,
        e164,
        reason: valid ? undefined : 'INVALID_FORMAT',
      };
    }

    // Fallback for unlisted ITU-T E.164 territories (e.g. +354 Iceland, +679 Fiji)
    const e164 = `+${allDigits}`;
    const valid = /^[1-9][0-9]{6,14}$/.test(allDigits);
    return {
      valid,
      country: defaultCountry,
      countryDetected: false,
      nationalDigits: allDigits,
      formattedNational: allDigits,
      formattedInternational: e164,
      e164: valid ? e164 : '',
      reason: valid ? undefined : allDigits.length < 7 ? 'TOO_SHORT' : 'TOO_LONG',
    };
  }

  // Case 2: Unambiguous US/NANP `1 (415) 555-2671` pasted even when another country is selected
  if (
    defaultCountry.dialCode !== '1' &&
    /^1[\s.-]*\([2-9][0-9]{2}\)[\s.-]*[2-9][0-9]{2}[\s.-]*[0-9]{4}$/.test(cleanedRaw)
  ) {
    const us = getPhoneCountryByIso2('US');
    const national = cleanedRaw.replace(/[^0-9]/g, '').slice(1);
    const formattedNational = formatNationalDigits(national, us);
    return {
      valid: true,
      country: us,
      countryDetected: true,
      nationalDigits: national,
      formattedNational,
      formattedInternational: `+1 ${formattedNational}`,
      e164: `+1${national}`,
    };
  }

  // Case 3: National / local input under currently selected country
  // Handle embedded `(0)` trunk notation like `(0) 812-3456-7890`
  const withoutParenZero =
    defaultCountry.trunkPrefix === '0'
      ? cleanedRaw.replace(/^\(\s*0\s*\)/, '')
      : cleanedRaw;
  let digits = withoutParenZero.replace(/[^0-9]/g, '');

  if (!digits) {
    return {
      valid: false,
      country: defaultCountry,
      countryDetected: false,
      nationalDigits: '',
      formattedNational: '',
      formattedInternational: '',
      e164: '',
      reason: 'EMPTY',
    };
  }

  // Auto-strip redundant leading dial code when user pastes e.g. `6281234567890` in ID mode
  // or `14155552671` in US mode
  if (digits.startsWith(defaultCountry.dialCode)) {
    const remainder = digits.slice(defaultCountry.dialCode.length);
    const remainderNoTrunk =
      defaultCountry.trunkPrefix === '0' && remainder.startsWith('0')
        ? remainder.replace(/^0+/, '')
        : remainder;

    const looksLikeFullWithDial =
      remainderNoTrunk.length >= defaultCountry.minLen &&
      remainderNoTrunk.length <= defaultCountry.maxLen &&
      defaultCountry.nationalRegex.test(remainderNoTrunk) &&
      // Guard against stripping legitimate national numbers that happen to begin with dialCode
      (digits.length > defaultCountry.maxLen ||
        (defaultCountry.dialCode === '1' && digits.length === 11) ||
        (defaultCountry.dialCode === '62' && remainderNoTrunk.startsWith('8') && digits.length >= 11) ||
        (defaultCountry.dialCode === '44' && remainderNoTrunk.startsWith('7') && digits.length === 12) ||
        (defaultCountry.dialCode === '60' && remainderNoTrunk.startsWith('1') && digits.length >= 11));

    if (looksLikeFullWithDial) {
      digits = remainderNoTrunk;
    }
  }

  // Auto-correct local trunk prefix (e.g. `0812...` -> `812...` in ID, `07911...` -> `7911...` in GB)
  const national = stripTrunkPrefix(digits, defaultCountry, {
    preserveSingleTrunk: Boolean(options?.interactive),
  });

  const formattedNational =
    options?.interactive && defaultCountry.trunkPrefix && national === defaultCountry.trunkPrefix
      ? national
      : formatNationalDigits(national, defaultCountry);

  const e164 =
    national && !(defaultCountry.trunkPrefix && national === defaultCountry.trunkPrefix)
      ? `+${defaultCountry.dialCode}${national}`
      : '';

  if (national.length < defaultCountry.minLen) {
    return {
      valid: false,
      country: defaultCountry,
      countryDetected: false,
      nationalDigits: national,
      formattedNational,
      formattedInternational: e164 ? `+${defaultCountry.dialCode} ${formattedNational}` : '',
      e164,
      reason: 'TOO_SHORT',
    };
  }

  if (national.length > defaultCountry.maxLen) {
    return {
      valid: false,
      country: defaultCountry,
      countryDetected: false,
      nationalDigits: national,
      formattedNational,
      formattedInternational: e164 ? `+${defaultCountry.dialCode} ${formattedNational}` : '',
      e164,
      reason: 'TOO_LONG',
    };
  }

  const valid =
    defaultCountry.nationalRegex.test(national) &&
    e164.length >= 8 &&
    e164.length <= 16;

  return {
    valid,
    country: defaultCountry,
    countryDetected: false,
    nationalDigits: national,
    formattedNational,
    formattedInternational: `+${defaultCountry.dialCode} ${formattedNational}`,
    e164,
    reason: valid ? undefined : 'INVALID_FORMAT',
  };
}

/**
 * Filter countries by search query (localized name, English name, ISO2, or dial code).
 */
export function filterPhoneCountries(query: string, locale: 'id' | 'en'): PhoneCountry[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...PHONE_COUNTRIES];
  const digitsQuery = q.replace(/[^0-9]/g, '');

  return PHONE_COUNTRIES.filter((c) => {
    const localized = c.name[locale].toLowerCase();
    const en = c.name.en.toLowerCase();
    const id = c.name.id.toLowerCase();
    const iso = c.iso2.toLowerCase();
    const dialWithPlus = `+${c.dialCode}`;
    return (
      localized.includes(q) ||
      en.includes(q) ||
      id.includes(q) ||
      iso === q ||
      dialWithPlus.includes(q) ||
      (digitsQuery.length > 0 && c.dialCode.startsWith(digitsQuery))
    );
  });
}
