export interface LocaleOption {
  code: string;
  label: string;
  nativeLabel: string;
  dir: 'ltr' | 'rtl';
}

export const SUPPORTED_LOCALES: LocaleOption[] = [
  { code: 'en', label: 'English', nativeLabel: 'English', dir: 'ltr' },
  { code: 'ta', label: 'Tamil', nativeLabel: 'தமிழ்', dir: 'ltr' },
  { code: 'ta-Latn', label: 'Tanglish', nativeLabel: 'Tanglish (Tamil+EN)', dir: 'ltr' },
  { code: 'hi', label: 'Hindi', nativeLabel: 'हिन्दी', dir: 'ltr' },
  { code: 'te', label: 'Telugu', nativeLabel: 'తెలుగు', dir: 'ltr' },
  { code: 'ml', label: 'Malayalam', nativeLabel: 'മലയാളം', dir: 'ltr' },
  { code: 'kn', label: 'Kannada', nativeLabel: 'ಕನ್ನಡ', dir: 'ltr' },
  { code: 'bn', label: 'Bengali', nativeLabel: 'বাংলা', dir: 'ltr' },
  { code: 'mr', label: 'Marathi', nativeLabel: 'मराठी', dir: 'ltr' },
  { code: 'gu', label: 'Gujarati', nativeLabel: 'ગુજરાતી', dir: 'ltr' },
  { code: 'ur', label: 'Urdu', nativeLabel: 'اردو', dir: 'rtl' },
];

export type TranslationKey =
  | 'nav.chats'
  | 'nav.calls'
  | 'nav.updates'
  | 'nav.communities'
  | 'nav.channels'
  | 'nav.ai'
  | 'nav.settings'
  | 'action.send'
  | 'action.search'
  | 'action.newChat'
  | 'placeholder.message'
  | 'tagline';

export const I18N_MESSAGES: Record<string, Record<TranslationKey, string>> = {
  en: {
    'nav.chats': 'Chats',
    'nav.calls': 'Calls',
    'nav.updates': 'Updates',
    'nav.communities': 'Communities',
    'nav.channels': 'Channels',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'Settings',
    'action.send': 'Send',
    'action.search': 'Search',
    'action.newChat': 'New Chat',
    'placeholder.message': 'Type an encrypted message...',
    tagline: 'Connect Beyond Boundaries.',
  },
  ta: {
    'nav.chats': 'அரட்டைகள்',
    'nav.calls': 'அழைப்புகள்',
    'nav.updates': 'புதுப்பிப்புகள்',
    'nav.communities': 'சமூகங்கள்',
    'nav.channels': 'சேனல்கள்',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'அமைப்புகள்',
    'action.send': 'அனுப்பு',
    'action.search': 'தேடு',
    'action.newChat': 'புதிய அரட்டை',
    'placeholder.message': 'மறைகுறியாக்கப்பட்ட செய்தியைத் தட்டச்சு செய்க...',
    tagline: 'எல்லைகளைக் கடந்து இணையுங்கள்.',
  },
  'ta-Latn': {
    'nav.chats': 'Chats',
    'nav.calls': 'Calls',
    'nav.updates': 'Updates',
    'nav.communities': 'Groups',
    'nav.channels': 'Channels',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'Settings',
    'action.send': 'Anuppu',
    'action.search': 'Thedu',
    'action.newChat': 'Pudhu Chat',
    'placeholder.message': 'Encrypted message type pannunga...',
    tagline: 'Ellaigalai kadandhu inaiyungal.',
  },
  hi: {
    'nav.chats': 'चैट',
    'nav.calls': 'कॉल',
    'nav.updates': 'अपडेट',
    'nav.communities': 'समुदाय',
    'nav.channels': 'चैनल',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'सेटिंग्स',
    'action.send': 'भेजें',
    'action.search': 'खोजें',
    'action.newChat': 'नई चैट',
    'placeholder.message': 'एन्क्रिप्टेड संदेश लिखें...',
    tagline: 'सीमाओं से परे जुड़ें।',
  },
  te: {
    'nav.chats': 'చాట్‌లు',
    'nav.calls': 'కాల్స్',
    'nav.updates': 'అప్‌డేట్‌లు',
    'nav.communities': 'కమ్యూనిటీలు',
    'nav.channels': 'ఛానెల్స్',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'సెట్టింగ్‌లు',
    'action.send': 'పంపండి',
    'action.search': 'వెతకండి',
    'action.newChat': 'కొత్త చాట్',
    'placeholder.message': 'ఎన్‌క్రిప్టెడ్ సందేశం టైప్ చేయండి...',
    tagline: 'సరిహద్దులు దాటి కనెక్ట్ అవ్వండి.',
  },
  ml: {
    'nav.chats': 'ചാറ്റുകൾ',
    'nav.calls': 'കോളുകൾ',
    'nav.updates': 'അപ്ഡേറ്റുകൾ',
    'nav.communities': 'കമ്മ്യൂണിറ്റികൾ',
    'nav.channels': 'ചാനലുകൾ',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'ക്രമീകരണങ്ങൾ',
    'action.send': 'അയയ്ക്കുക',
    'action.search': 'തിരയുക',
    'action.newChat': 'പുതിയ ചാറ്റ്',
    'placeholder.message': 'എൻക്രിപ്റ്റുചെയ്ത സന്ദേശം ടൈപ്പ് ചെയ്യുക...',
    tagline: 'അതിരുകൾക്കപ്പുറം ബന്ധിപ്പിക്കുക.',
  },
  kn: {
    'nav.chats': 'ಚಾಟ್‌ಗಳು',
    'nav.calls': 'ಕರೆಗಳು',
    'nav.updates': 'ಅಪ್‌ಡೇಟ್‌ಗಳು',
    'nav.communities': 'ಸಮುದಾಯಗಳು',
    'nav.channels': 'ಚಾನೆಲ್‌ಗಳು',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'ಸೆಟ್ಟಿಂಗ್‌ಗಳು',
    'action.send': 'ಕಳುಹಿಸಿ',
    'action.search': 'ಹುಡುಕಿ',
    'action.newChat': 'ಹೊಸ ಚಾಟ್',
    'placeholder.message': 'ಎನ್‌ಕ್ರಿಪ್ಟ್ ಮಾಡಿದ ಸಂದೇಶವನ್ನು ಟೈಪ್ ಮಾಡಿ...',
    tagline: 'ಗಡಿಗಳನ್ನು ಮೀರಿ ಸಂಪರ್ಕಿಸಿ.',
  },
  bn: {
    'nav.chats': 'চ্যাট',
    'nav.calls': 'কল',
    'nav.updates': 'আপডেট',
    'nav.communities': 'কমিউনিটি',
    'nav.channels': 'চ্যানেল',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'সেটিংস',
    'action.send': 'পাঠান',
    'action.search': 'খুঁজুন',
    'action.newChat': 'নতুন চ্যাট',
    'placeholder.message': 'এনক্রিপ্টেড বার্তা লিখুন...',
    tagline: 'সীমানা ছাড়িয়ে যুক্ত হোন।',
  },
  mr: {
    'nav.chats': 'चॅट्स',
    'nav.calls': 'कॉल्स',
    'nav.updates': 'अपडेट्स',
    'nav.communities': 'समुदाय',
    'nav.channels': 'चॅनेल्स',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'सेटिंग्ज',
    'action.send': 'पाठवा',
    'action.search': 'शोधा',
    'action.newChat': 'नवीन चॅट',
    'placeholder.message': 'एन्क्रिप्टेड संदेश टाइप करा...',
    tagline: 'सीमांच्या पलीकडे जोडा.',
  },
  gu: {
    'nav.chats': 'ચેટ્સ',
    'nav.calls': 'કોલ્સ',
    'nav.updates': 'અપડેટ્સ',
    'nav.communities': 'સમુદાયો',
    'nav.channels': 'ચેનલ્સ',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'સેટિંગ્સ',
    'action.send': 'મોકલો',
    'action.search': 'શોધો',
    'action.newChat': 'નવી ચેટ',
    'placeholder.message': 'એન્ક્રિપ્ટેડ સંદેશ ટાઈપ કરો...',
    tagline: 'સીમાઓથી પર જોડાઓ.',
  },
  ur: {
    'nav.chats': 'چیٹس',
    'nav.calls': 'کالز',
    'nav.updates': 'اپ ڈیٹس',
    'nav.communities': 'کمیونٹیز',
    'nav.channels': 'چینلز',
    'nav.ai': 'ZYRO AI',
    'nav.settings': 'ترتیبات',
    'action.send': 'بھیجیں',
    'action.search': 'تلاش کریں',
    'action.newChat': 'نئی چیٹ',
    'placeholder.message': 'خفیہ کردہ پیغام لکھیں...',
    tagline: 'سرحدوں سے آگے جڑیں۔',
  },
};

export function getLocaleDir(code: string): 'ltr' | 'rtl' {
  return SUPPORTED_LOCALES.find((l) => l.code === code)?.dir ?? 'ltr';
}

export function t(locale: string, key: TranslationKey): string {
  return I18N_MESSAGES[locale]?.[key] ?? I18N_MESSAGES.en[key];
}

export function detectLanguageHeuristic(text: string): string {
  if (/[\u0B80-\u0BFF]/.test(text)) return 'ta';
  if (/[\u0C00-\u0C7F]/.test(text)) return 'te';
  if (/[\u0D00-\u0D7F]/.test(text)) return 'ml';
  if (/[\u0C80-\u0CFF]/.test(text)) return 'kn';
  if (/[\u0980-\u09FF]/.test(text)) return 'bn';
  if (/[\u0A80-\u0AFF]/.test(text)) return 'gu';
  if (/[\u0600-\u06FF]/.test(text)) return 'ur';
  if (/[\u0900-\u097F]/.test(text)) return 'hi';
  const tanglishWords = /\b(vanakkam|eppadi|irukkinga|nandri|pa|bro|da|machan|ennada|seri|ponga|vanga|romba|illa|aama|sollunga|panren|pannunga)\b/i;
  if (tanglishWords.test(text)) return 'ta-Latn';
  return 'en';
}
