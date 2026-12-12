export type Locale = 'id' | 'en';

export const MONTHS: Record<Locale, string[]> = {
  id: [
    'Januari',
    'Februari',
    'Maret',
    'April',
    'Mei',
    'Juni',
    'Juli',
    'Agustus',
    'September',
    'Oktober',
    'November',
    'Desember',
  ],
  en: [
    'January',
    'February',
    'March',
    'April',
    'May',
    'June',
    'July',
    'August',
    'September',
    'October',
    'November',
    'December',
  ],
};

export interface Dictionary {
  brandTitle: string;
  loginTitle: string;
  loginSubtitle: string;
  loginSubtitleWithApp: (appName: string) => string;
  identifierLabel: string;
  identifierLabelWithPhone: string;
  forgotEmail: string;
  guestNoticePrefix: string;
  guestNoticeLink: string;
  createAccount: string;
  accountTypePersonal: string;
  accountTypeOrg: string;
  accountTypeBusiness: string;
  next: string;
  back: string;
  cancel: string;
  continue: string;
  signIn: string;
  skipForNow: string;
  orContinueWith: string;
  continueGoogle: string;
  continueFacebook: string;
  continueX: string;
  continueGithub: string;
  continueWithProvider: (providerName: string) => string;
  moreSocialProviders: string;
  moreSocialModalTitle: string;
  moreSocialModalSubtitle: string;
  continueLegacy: string;
  continuePasskey: string;
  welcome: string;
  passwordLabel: string;
  showPassword: string;
  tryAnotherWay: string;
  forgotPassword: string;
  passwordDisabledNotice: string;
  passwordlessTitle: string;
  passwordlessSubtitle: string;
  sendCode: string;
  resendCode: string;
  enterCodeLabel: string;
  verifyAndSignIn: string;
  twoFactorTitle: string;
  twoFactorSubtitle: string;
  methodTotp: string;
  methodTotpDesc: string;
  methodRecoveryEmail: string;
  methodRecoveryEmailDesc: string;
  methodRecoveryPhrase: string;
  methodRecoveryPhraseDesc: string;
  methodPasskey: string;
  methodPasskeyDesc: string;
  methodPhone: string;
  methodPhoneDesc: string;
  signupNameTitle: string;
  signupNameSubtitle: string;
  firstNameLabel: string;
  middleNameLabel: string;
  lastNameLabel: string;
  signupBasicTitle: string;
  signupBasicSubtitle: string;
  birthPlaceLabel: string;
  dayLabel: string;
  monthLabel: string;
  yearLabel: string;
  genderLabel: string;
  genderFemale: string;
  genderMale: string;
  genderPreferNot: string;
  genderCustom: string;
  customGenderLabel: string;
  whyAskBirthdayLink: string;
  whyAskBirthdayTitle: string;
  whyAskBirthdayP1: string;
  whyAskBirthdayP2: string;
  whyAskBirthdayPrivacyTitle: string;
  whyAskBirthdayPrivacyBody: string;
  signupVerifyEmailTitle: string;
  signupVerifyEmailSubtitle: string;
  signupVerifyContactTitle: string;
  signupVerifyContactSubtitle: string;
  verifyTabEmail: string;
  verifyTabPhone: string;
  existingEmailLabel: string;
  existingEmailHint: string;
  existingPhoneLabel: string;
  existingPhoneHint: string;
  phoneChannelSelectLabel: string;
  phoneCategoryLabel: string;
  phoneCatOtp: string;
  phoneCatMissedCall: string;
  phoneCatReverseOtp: string;
  phoneChannelVoiceCall: string;
  sendMissedCallBtn: string;
  missedCallSentBanner: (phone: string, digitsLength: number, maskedPrefix: string) => string;
  missedCallDigitsLabel: (digitsLength: number) => string;
  reverseOtpStartBtn: string;
  reverseOtpChannelLabel: string;
  reverseOtpInstructions: (code: string, destination: string, channelLabel: string) => string;
  reverseOtpOpenAppBtn: (channelLabel: string) => string;
  reverseOtpCheckStatusBtn: string;
  verifyEmailCodeSent: (email: string) => string;
  verifyPhoneCodeSent: (phone: string, channelLabel: string) => string;
  signupUsernameTitle: string;
  signupUsernameSubtitle: string;
  chooseOwnUsername: string;
  usernameLabel: string;
  usernameHelper: string;
  vzMailPreviewLabel: string;
  vzMailReserveNotice: string;
  vzMailOptInCheckboxPrefix: string;
  vzMailOptInLaterNote: string;
  vzMailStatusActive: string;
  vzMailStatusReserved: string;
  vzMailActivateAction: string;
  vzMailModalTitle: string;
  vzMailModalSubtitle: (vzMail: string) => string;
  vzMailModalConsentLabel: string;
  vzMailModalUsernameHint: string;
  vzMailActivateConfirmBtn: string;
  signupPasswordTitle: string;
  signupPasswordSubtitle: string;
  createPasswordLabel: string;
  confirmPasswordLabel: string;
  passwordCanDisableNote: string;
  passwordStrengthLabel: Record<'weak' | 'fair' | 'good' | 'strong', string>;
  signupRecoveryTitle: string;
  signupRecoverySubtitle: string;
  copyWords: string;
  copiedWords: string;
  savedPhraseCheckbox: string;
  finishCreateAccount: string;
  consentTitle: (appName: string) => string;
  consentSubtitle: (appName: string) => string;
  consentWillAccess: (appName: string) => string;
  consentAllow: string;
  accountHubTitle: string;
  accountHubSubtitle: string;
  manageAccountBtn: string;
  manageAccountSoon: string;
  publicProfileBtn: string;
  openVzMailBtn: string;
  openVzPortalBtn: string;
  openServiceBtn: (appName: string) => string;
  resumeServiceConsentBtn: (appName: string) => string;
  resumeServiceConsentDesc: (appName: string) => string;
  securityOptionsBtn: string;
  switchAccountBtn: string;
  signOutBtn: string;
  footerHelp: string;
  footerPrivacy: string;
  footerTerms: string;
  close: string;
  securityTitle: string;
  securitySubtitle: string;
  passwordSignInToggle: string;
  passwordSignInToggleDesc: string;
  saveChanges: string;
  enabled: string;
  notSet: string;
  setup: string;
  remove: string;
  chooseAccountTitle: string;
  chooseAccountSubtitle: string;
  useAnotherAccount: string;
  recoverTitle: string;
  recoverSubtitle: string;
  recoverSubtitleWithPhone: string;
  themeLabel: string;
  themeLight: string;
  themeDark: string;
  themeSystem: string;
}

export const DICTIONARY: Record<Locale, Dictionary> = {
  id: {
    brandTitle: 'Akun VZ',
    loginTitle: 'Login',
    loginSubtitle: 'Gunakan Akun VZ Anda',
    loginSubtitleWithApp: (appName) => `Lanjutkan ke ${appName}`,
    identifierLabel: 'Email atau nama pengguna',
    identifierLabelWithPhone: 'Email, nomor telepon, atau nama pengguna',
    forgotEmail: 'Lupa email atau nama pengguna?',
    guestNoticePrefix: 'Bukan perangkat Anda? Gunakan mode pribadi untuk masuk dengan aman.',
    guestNoticeLink: 'Pelajari selengkapnya',
    createAccount: 'Buat akun',
    accountTypePersonal: 'Untuk penggunaan pribadi saya',
    accountTypeOrg: 'Untuk organisasi atau komunitas',
    accountTypeBusiness: 'Untuk kerja atau bisnis saya',
    next: 'Berikutnya',
    back: 'Kembali',
    cancel: 'Batal',
    continue: 'Lanjutkan',
    signIn: 'Masuk',
    skipForNow: 'Lewati untuk sekarang',
    orContinueWith: 'atau masuk dengan',
    continueGoogle: 'Lanjutkan dengan Google',
    continueFacebook: 'Lanjutkan dengan Facebook',
    continueX: 'Lanjutkan dengan X',
    continueGithub: 'Lanjutkan dengan GitHub',
    continueWithProvider: (name) => `Lanjutkan dengan ${name}`,
    moreSocialProviders: 'Opsi lainnya (X, GitHub, TikTok, ...)',
    moreSocialModalTitle: 'Masuk dengan penyedia lain',
    moreSocialModalSubtitle:
      'Pilih akun lain yang Anda miliki untuk terhubung otomatis ke ekosistem VZ.',
    continueLegacy: 'Masuk dengan Akun VZ Lama',
    continuePasskey: 'Masuk dengan Kunci Sandi',
    welcome: 'Selamat datang',
    passwordLabel: 'Masukkan sandi Anda',
    showPassword: 'Tampilkan sandi',
    tryAnotherWay: 'Coba cara lain',
    forgotPassword: 'Lupa sandi?',
    passwordDisabledNotice:
      'Login dengan kata sandi sedang dinonaktifkan pada akun ini. Silakan masuk tanpa sandi menggunakan kode verifikasi atau kunci sandi.',
    passwordlessTitle: 'Masuk tanpa sandi',
    passwordlessSubtitle: 'Verifikasi langsung tanpa memerlukan langkah tambahan.',
    sendCode: 'Kirim kode verifikasi',
    resendCode: 'Kirim ulang kode',
    enterCodeLabel: 'Masukkan kode 6 digit',
    verifyAndSignIn: 'Verifikasi & Masuk',
    twoFactorTitle: 'Verifikasi 2 Langkah',
    twoFactorSubtitle:
      'Untuk menjaga keamanan akun Anda, konfirmasi identitas Anda dengan salah satu metode berikut.',
    methodTotp: 'Aplikasi Authenticator',
    methodTotpDesc: 'Masukkan kode 6 digit dari aplikasi autentikator Anda',
    methodRecoveryEmail: 'Email pemulihan',
    methodRecoveryEmailDesc: 'Kirim kode sekali pakai ke email pemulihan Anda',
    methodRecoveryPhrase: '12 kata pemulihan',
    methodRecoveryPhraseDesc: 'Konfirmasi kata terpilih dari frasa pemulihan Anda',
    methodPasskey: 'Kunci sandi (Passkey)',
    methodPasskeyDesc: 'Gunakan sidik jari, pengenalan wajah, atau kunci perangkat',
    methodPhone: 'Nomor telepon (Telegram, WhatsApp, SMS)',
    methodPhoneDesc: 'Terima kode verifikasi instan melalui pesan pilihan Anda',
    signupNameTitle: 'Buat Akun VZ',
    signupNameSubtitle: 'Masukkan nama Anda',
    firstNameLabel: 'Nama depan',
    middleNameLabel: 'Nama tengah (opsional)',
    lastNameLabel: 'Nama belakang (opsional)',
    signupBasicTitle: 'Informasi dasar',
    signupBasicSubtitle: 'Masukkan tempat, tanggal lahir, dan gender',
    birthPlaceLabel: 'Tempat lahir (opsional)',
    dayLabel: 'Hari',
    monthLabel: 'Bulan',
    yearLabel: 'Tahun',
    genderLabel: 'Gender',
    genderFemale: 'Wanita',
    genderMale: 'Pria',
    genderPreferNot: 'Tidak ingin memberi tahu',
    genderCustom: 'Kustom',
    customGenderLabel: 'Sebutkan gender Anda',
    whyAskBirthdayLink: 'Alasan kami meminta tanggal lahir dan gender Anda',
    whyAskBirthdayTitle: 'Alasan kami meminta tanggal lahir dan gender',
    whyAskBirthdayP1:
      'Membagikan tanggal lahir Anda bersifat wajib. Kami menggunakan tanggal lahir Anda untuk memastikan bahwa Anda memenuhi persyaratan usia untuk layanan tertentu di ekosistem VZ dan untuk pengalaman yang lebih sesuai.',
    whyAskBirthdayP2:
      'Membagikan gender Anda bersifat opsional. Informasi gender hanya digunakan untuk menyesuaikan tampilan dan personalisasi layanan Anda.',
    whyAskBirthdayPrivacyTitle: 'Catatan privasi:',
    whyAskBirthdayPrivacyBody:
      'Secara default, tempat lahir, tanggal lahir, dan gender Anda bersifat pribadi dan tidak dibagikan kepada pengguna lain.',
    signupVerifyEmailTitle: 'Gunakan email yang sudah Anda miliki',
    signupVerifyEmailSubtitle:
      'Verifikasi email aktif Anda terlebih dahulu untuk membuat Akun VZ dan mencadangkan nama pengguna Anda.',
    signupVerifyContactTitle: 'Verifikasi email atau nomor telepon',
    signupVerifyContactSubtitle:
      'Pilih verifikasi melalui email aktif atau nomor telepon Anda untuk membuat Akun VZ dan mencadangkan nama pengguna Anda.',
    verifyTabEmail: 'Email',
    verifyTabPhone: 'Nomor Telepon',
    existingEmailLabel: 'Alamat email aktif Anda',
    existingEmailHint: 'Anda perlu mengonfirmasi bahwa email ini milik Anda',
    existingPhoneLabel: 'Nomor telepon aktif Anda',
    existingPhoneHint: 'Format Indonesia (08...) atau internasional (+62...)',
    phoneChannelSelectLabel: 'Kirim kode verifikasi melalui:',
    phoneCategoryLabel: 'Pilih metode verifikasi telepon:',
    phoneCatOtp: 'Kode OTP',
    phoneCatMissedCall: 'Missed Call',
    phoneCatReverseOtp: 'Kirim Teks',
    phoneChannelVoiceCall: 'Telepon Suara',
    sendMissedCallBtn: 'Panggil (Missed Call)',
    missedCallSentBanner: (phone, digitsLength, maskedPrefix) =>
      `Kami melakukan panggilan missed call ke ${phone} dari ${maskedPrefix}. Tidak perlu diangkat — masukkan ${digitsLength} digit terakhir nomor pemanggil.`,
    missedCallDigitsLabel: (digitsLength) => `Masukkan ${digitsLength} digit terakhir pemanggil`,
    reverseOtpStartBtn: 'Buat kode verifikasi',
    reverseOtpChannelLabel: 'Kirim teks verifikasi ke kami melalui:',
    reverseOtpInstructions: (code, destination, channelLabel) =>
      `Kirim pesan berisi kode ${code} ke ${destination} lewat ${channelLabel} menggunakan nomor telepon Anda, lalu ketuk tombol cek status di bawah.`,
    reverseOtpOpenAppBtn: (channelLabel) => `Buka ${channelLabel} & Kirim Kode`,
    reverseOtpCheckStatusBtn: 'Saya sudah kirim — Cek Verifikasi',
    verifyEmailCodeSent: (email) => `Kode verifikasi 6 digit telah dikirim ke ${email}.`,
    verifyPhoneCodeSent: (phone, channelLabel) =>
      `Kode verifikasi 6 digit telah dikirim ke ${phone} melalui ${channelLabel}.`,
    signupUsernameTitle: 'Pilih nama pengguna Anda',
    signupUsernameSubtitle:
      'Nama pengguna Anda otomatis mencadangkan alamat @imy.li agar tidak bisa dipakai orang lain.',
    chooseOwnUsername: 'Buat nama pengguna Anda sendiri',
    usernameLabel: 'Nama pengguna',
    usernameHelper: 'Gunakan 3–32 karakter: huruf kecil, angka, titik, garis bawah, atau tanda hubung.',
    vzMailPreviewLabel: 'Handle & cadangan VZ Mail',
    vzMailReserveNotice:
      'Alamat @imy.li Anda aman dicadangkan khusus untuk akun ini. Kotak masuk VZ Mail baru aktif jika Anda memilih untuk mengaktifkannya.',
    vzMailOptInCheckboxPrefix: 'Aktifkan kotak masuk VZ Mail sekarang dan setujui',
    vzMailOptInLaterNote:
      'Opsional — jika tidak dicentang, Anda tetap bisa mengaktifkan VZ Mail kapan saja nanti di mail.vz.gay.',
    vzMailStatusActive: 'Aktif',
    vzMailStatusReserved: 'Dicadangkan · Belum diaktifkan',
    vzMailActivateAction: 'Aktifkan',
    vzMailModalTitle: 'Aktifkan kotak masuk VZ Mail',
    vzMailModalSubtitle: (vzMail) =>
      `Alamat ${vzMail} sudah dicadangkan untuk Akun VZ Anda. Setujui ketentuan berikut untuk mengaktifkan layanan VZ Mail.`,
    vzMailModalConsentLabel:
      'Saya menyetujui Persyaratan Layanan dan Kebijakan Privasi VZ untuk mengaktifkan kotak masuk VZ Mail ini.',
    vzMailModalUsernameHint:
      'Tips: Akun Anda masih memiliki 1× kesempatan mengubah nama pengguna sebelum mengaktifkan kotak masuk permanen di',
    vzMailActivateConfirmBtn: 'Aktifkan VZ Mail',
    signupPasswordTitle: 'Buat sandi yang kuat',
    signupPasswordSubtitle:
      'Buat sandi yang aman dengan campuran huruf, angka, dan simbol.',
    createPasswordLabel: 'Kata sandi',
    confirmPasswordLabel: 'Konfirmasi kata sandi',
    passwordCanDisableNote:
      'Anda dapat mengubah atau menonaktifkan login kata sandi nanti melalui opsi masuk di pengaturan akun.',
    passwordStrengthLabel: {
      weak: 'Lemah',
      fair: 'Cukup',
      good: 'Baik',
      strong: 'Kuat',
    },
    signupRecoveryTitle: 'Simpan 12 kata pemulihan',
    signupRecoverySubtitle:
      'Gunakan 12 kata ini untuk memulihkan akun atau verifikasi 2 langkah jika Anda kehilangan akses perangkat.',
    copyWords: 'Salin 12 kata',
    copiedWords: 'Tersalin',
    savedPhraseCheckbox: 'Saya sudah menyimpan 12 kata pemulihan ini di tempat yang aman.',
    finishCreateAccount: 'Selesai & Buat Akun',
    consentTitle: (appName) => `Masuk ke ${appName}`,
    consentSubtitle: (appName) =>
      `Dengan melanjutkan, Akun VZ akan membagikan informasi dasar Anda kepada ${appName}.`,
    consentWillAccess: (appName) => `${appName} akan dapat melihat:`,
    consentAllow: 'Lanjutkan',
    accountHubTitle: 'Anda telah masuk',
    accountHubSubtitle: 'Satu Akun VZ untuk mengakses seluruh layanan ekosistem VZ.',
    manageAccountBtn: 'Kelola Akun VZ Anda',
    manageAccountSoon: 'Dasbor lengkap (profil, tagihan & layanan) segera hadir di myaccount.vz.gay',
    publicProfileBtn: 'Lihat Profil Publik',
    openVzMailBtn: 'Buka VZ Mail',
    openVzPortalBtn: 'Jelajahi Layanan VZ',
    openServiceBtn: (appName) => `Buka ${appName}`,
    resumeServiceConsentBtn: (appName) => `Lanjutkan masuk ke ${appName}`,
    resumeServiceConsentDesc: (appName) =>
      `Selesaikan persetujuan akses untuk kembali langsung ke ${appName}`,
    securityOptionsBtn: 'Opsi Masuk & Verifikasi 2 Langkah',
    switchAccountBtn: 'Ganti akun',
    signOutBtn: 'Keluar',
    footerHelp: 'Bantuan',
    footerPrivacy: 'Privasi',
    footerTerms: 'Persyaratan',
    close: 'Tutup',
    securityTitle: 'Opsi Masuk & Keamanan',
    securitySubtitle:
      'Atur metode verifikasi 2 langkah, kata sandi, dan pemulihan akun Anda.',
    passwordSignInToggle: 'Izinkan masuk dengan kata sandi',
    passwordSignInToggleDesc:
      'Nonaktifkan jika Anda ingin masuk sepenuhnya tanpa kata sandi menggunakan kode email atau kunci sandi.',
    saveChanges: 'Simpan',
    enabled: 'Aktif',
    notSet: 'Belum diatur',
    setup: 'Atur',
    remove: 'Nonaktifkan',
    chooseAccountTitle: 'Pilih akun',
    chooseAccountSubtitle: 'Pilih Akun VZ yang ingin Anda gunakan',
    useAnotherAccount: 'Gunakan akun lain',
    recoverTitle: 'Temukan akun Anda',
    recoverSubtitle: 'Masukkan email pemulihan atau 12 kata pemulihan Anda.',
    recoverSubtitleWithPhone: 'Pulihkan menggunakan email, nomor telepon, atau 12 kata pemulihan Anda.',
    themeLabel: 'Mode tampilan',
    themeLight: 'Terang',
    themeDark: 'Gelap',
    themeSystem: 'Sistem',
  },
  en: {
    brandTitle: 'VZ Account',
    loginTitle: 'Sign in',
    loginSubtitle: 'Use your VZ Account',
    loginSubtitleWithApp: (appName) => `to continue to ${appName}`,
    identifierLabel: 'Email or username',
    identifierLabelWithPhone: 'Email, phone number, or username',
    forgotEmail: 'Forgot email or username?',
    guestNoticePrefix: 'Not your device? Use a private window to sign in safely.',
    guestNoticeLink: 'Learn more',
    createAccount: 'Create account',
    accountTypePersonal: 'For my personal use',
    accountTypeOrg: 'For my organization or community',
    accountTypeBusiness: 'For work or my business',
    next: 'Next',
    back: 'Back',
    cancel: 'Cancel',
    continue: 'Continue',
    signIn: 'Sign in',
    skipForNow: 'Skip for now',
    orContinueWith: 'or continue with',
    continueGoogle: 'Continue with Google',
    continueFacebook: 'Continue with Facebook',
    continueX: 'Continue with X',
    continueGithub: 'Continue with GitHub',
    continueWithProvider: (name) => `Continue with ${name}`,
    moreSocialProviders: 'More options (X, GitHub, TikTok, ...)',
    moreSocialModalTitle: 'Sign in with another account',
    moreSocialModalSubtitle:
      'Choose another account you own to connect seamlessly to the VZ ecosystem.',
    continueLegacy: 'Sign in with Legacy VZ Account',
    continuePasskey: 'Sign in with a Passkey',
    welcome: 'Welcome',
    passwordLabel: 'Enter your password',
    showPassword: 'Show password',
    tryAnotherWay: 'Try another way',
    forgotPassword: 'Forgot password?',
    passwordDisabledNotice:
      'Password sign-in is turned off for this account. Please use a passwordless verification code or passkey.',
    passwordlessTitle: 'Passwordless sign-in',
    passwordlessSubtitle: 'Verify directly without an extra two-step prompt.',
    sendCode: 'Send verification code',
    resendCode: 'Resend code',
    enterCodeLabel: 'Enter 6-digit code',
    verifyAndSignIn: 'Verify & Sign in',
    twoFactorTitle: '2-Step Verification',
    twoFactorSubtitle:
      'To help keep your account safe, confirm your identity using one of these methods.',
    methodTotp: 'Authenticator app',
    methodTotpDesc: 'Enter the 6-digit code from your authenticator app',
    methodRecoveryEmail: 'Recovery email',
    methodRecoveryEmailDesc: 'Send a one-time code to your recovery email',
    methodRecoveryPhrase: '12-word recovery phrase',
    methodRecoveryPhraseDesc: 'Confirm selected words from your recovery phrase',
    methodPasskey: 'Passkey',
    methodPasskeyDesc: 'Use fingerprint, face recognition, or device key',
    methodPhone: 'Phone number (Telegram, WhatsApp, SMS)',
    methodPhoneDesc: 'Receive an instant verification code on your chosen channel',
    signupNameTitle: 'Create a VZ Account',
    signupNameSubtitle: 'Enter your name',
    firstNameLabel: 'First name',
    middleNameLabel: 'Middle name (optional)',
    lastNameLabel: 'Last name (optional)',
    signupBasicTitle: 'Basic information',
    signupBasicSubtitle: 'Enter your birth details and gender',
    birthPlaceLabel: 'Place of birth (optional)',
    dayLabel: 'Day',
    monthLabel: 'Month',
    yearLabel: 'Year',
    genderLabel: 'Gender',
    genderFemale: 'Female',
    genderMale: 'Male',
    genderPreferNot: 'Rather not say',
    genderCustom: 'Custom',
    customGenderLabel: 'Specify your gender',
    whyAskBirthdayLink: 'Why we ask for your birthday and gender',
    whyAskBirthdayTitle: 'Why we ask for your birthday and gender',
    whyAskBirthdayP1:
      'Sharing your date of birth is required. We use it to confirm age eligibility for specific VZ services and personalize your experience.',
    whyAskBirthdayP2:
      'Sharing your gender is optional and is only used to tailor how services address you.',
    whyAskBirthdayPrivacyTitle: 'Privacy note:',
    whyAskBirthdayPrivacyBody:
      'By default, your birth details and gender remain private and are not shared with other people.',
    signupVerifyEmailTitle: 'Use your existing email',
    signupVerifyEmailSubtitle:
      'Verify your existing email address first to create your VZ Account and reserve your username.',
    signupVerifyContactTitle: 'Verify your email or phone number',
    signupVerifyContactSubtitle:
      'Choose to verify with your existing email or phone number to create your VZ Account and reserve your username.',
    verifyTabEmail: 'Email',
    verifyTabPhone: 'Phone number',
    existingEmailLabel: 'Your existing email address',
    existingEmailHint: 'You need to confirm this email belongs to you',
    existingPhoneLabel: 'Your active phone number',
    existingPhoneHint: 'Indonesian format (08...) or international (+62...)',
    phoneChannelSelectLabel: 'Send verification code via:',
    phoneCategoryLabel: 'Choose phone verification method:',
    phoneCatOtp: 'OTP Code',
    phoneCatMissedCall: 'Missed Call',
    phoneCatReverseOtp: 'Send Text',
    phoneChannelVoiceCall: 'Voice Call',
    sendMissedCallBtn: 'Place Missed Call',
    missedCallSentBanner: (phone, digitsLength, maskedPrefix) =>
      `We placed a missed call to ${phone} from ${maskedPrefix}. No need to answer — enter the last ${digitsLength} digits of the caller number.`,
    missedCallDigitsLabel: (digitsLength) => `Enter last ${digitsLength} digits of caller`,
    reverseOtpStartBtn: 'Generate verification code',
    reverseOtpChannelLabel: 'Send verification text to us via:',
    reverseOtpInstructions: (code, destination, channelLabel) =>
      `Send a message containing ${code} to ${destination} on ${channelLabel} from your phone number, then tap check status below.`,
    reverseOtpOpenAppBtn: (channelLabel) => `Open ${channelLabel} & Send Code`,
    reverseOtpCheckStatusBtn: 'I sent the message — Verify',
    verifyEmailCodeSent: (email) => `A 6-digit verification code was sent to ${email}.`,
    verifyPhoneCodeSent: (phone, channelLabel) =>
      `A 6-digit verification code was sent to ${phone} via ${channelLabel}.`,
    signupUsernameTitle: 'Choose your username',
    signupUsernameSubtitle:
      'Your username reserves your matching @imy.li handle so nobody else can claim it.',
    chooseOwnUsername: 'Create your own username',
    usernameLabel: 'Username',
    usernameHelper: 'Use 3–32 characters: lowercase letters, numbers, dots, underscores, or hyphens.',
    vzMailPreviewLabel: 'Handle & reserved VZ Mail',
    vzMailReserveNotice:
      'Your @imy.li address is reserved exclusively for this account. Your VZ Mail inbox only turns on when you choose to opt in.',
    vzMailOptInCheckboxPrefix: 'Activate my VZ Mail inbox now and agree to the',
    vzMailOptInLaterNote:
      'Optional — leave unchecked to activate VZ Mail later anytime at mail.vz.gay.',
    vzMailStatusActive: 'Active',
    vzMailStatusReserved: 'Reserved · Not activated yet',
    vzMailActivateAction: 'Activate',
    vzMailModalTitle: 'Activate VZ Mail inbox',
    vzMailModalSubtitle: (vzMail) =>
      `${vzMail} is reserved for your VZ Account. Accept the terms below to activate your VZ Mail mailbox.`,
    vzMailModalConsentLabel:
      'I agree to the VZ Terms of Service and Privacy Policy to activate this VZ Mail inbox.',
    vzMailModalUsernameHint:
      'Tip: Your account still has a one-time username change available before activating a permanent inbox at',
    vzMailActivateConfirmBtn: 'Activate VZ Mail',
    signupPasswordTitle: 'Create a strong password',
    signupPasswordSubtitle:
      'Create a secure password with a mix of letters, numbers, and symbols.',
    createPasswordLabel: 'Password',
    confirmPasswordLabel: 'Confirm password',
    passwordCanDisableNote:
      'You can change or turn off password sign-in anytime later from your account sign-in options.',
    passwordStrengthLabel: {
      weak: 'Weak',
      fair: 'Fair',
      good: 'Good',
      strong: 'Strong',
    },
    signupRecoveryTitle: 'Save your 12-word recovery phrase',
    signupRecoverySubtitle:
      'Use these 12 words to recover your account or complete 2-step verification if you lose access to your device.',
    copyWords: 'Copy 12 words',
    copiedWords: 'Copied',
    savedPhraseCheckbox: 'I have saved these 12 recovery words in a safe place.',
    finishCreateAccount: 'Finish & Create Account',
    consentTitle: (appName) => `Sign in to ${appName}`,
    consentSubtitle: (appName) =>
      `By continuing, VZ Account will share your basic account information with ${appName}.`,
    consentWillAccess: (appName) => `${appName} will be able to view:`,
    consentAllow: 'Continue',
    accountHubTitle: 'You are signed in',
    accountHubSubtitle: 'One VZ Account across the entire VZ ecosystem.',
    manageAccountBtn: 'Manage your VZ Account',
    manageAccountSoon: 'Full dashboard (profile, billing & services) coming soon at myaccount.vz.gay',
    publicProfileBtn: 'View Public Profile',
    openVzMailBtn: 'Open VZ Mail',
    openVzPortalBtn: 'Explore VZ Services',
    openServiceBtn: (appName) => `Open ${appName}`,
    resumeServiceConsentBtn: (appName) => `Continue signing in to ${appName}`,
    resumeServiceConsentDesc: (appName) =>
      `Finish approving access to return directly to ${appName}`,
    securityOptionsBtn: 'Sign-in Options & 2-Step Verification',
    switchAccountBtn: 'Switch account',
    signOutBtn: 'Sign out',
    footerHelp: 'Help',
    footerPrivacy: 'Privacy',
    footerTerms: 'Terms',
    close: 'Close',
    securityTitle: 'Sign-in Options & Security',
    securitySubtitle:
      'Manage your 2-step verification methods, password preference, and recovery options.',
    passwordSignInToggle: 'Allow password sign-in',
    passwordSignInToggleDesc:
      'Turn off if you prefer going fully passwordless with email codes or passkeys.',
    saveChanges: 'Save',
    enabled: 'Active',
    notSet: 'Not set',
    setup: 'Set up',
    remove: 'Turn off',
    chooseAccountTitle: 'Choose an account',
    chooseAccountSubtitle: 'Select a VZ Account to continue',
    useAnotherAccount: 'Use another account',
    recoverTitle: 'Find your account',
    recoverSubtitle: 'Enter your recovery email or your 12-word recovery phrase.',
    recoverSubtitleWithPhone: 'Recover using your email, phone number, or 12-word recovery phrase.',
    themeLabel: 'Appearance',
    themeLight: 'Light',
    themeDark: 'Dark',
    themeSystem: 'System',
  },
};
