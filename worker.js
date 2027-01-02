// SC Intelligence backend. Every rule is enforced here, never in the page:
// the browser only ever receives what the signed-in person is cleared to see.
import { DurableObject } from 'cloudflare:workers';

const VERSION = '1.4.8';
const MIN = 60e3, HOUR = 60 * MIN, DAY = 24 * HOUR;
const SESSION_MS = { personnel: 24 * HOUR, operator: 12 * HOUR, executive: 4 * HOUR };
const FAIL_WINDOW = 15 * MIN, FAILS_PER_IP = 3, FAILS_GLOBAL = 60, LOCK_MAX = 6 * HOUR, LOCK_RESET = 6 * HOUR;
// Web Push (VAPID). The public key is safe to ship; the matching private key is the VAPID_PRIVATE_KEY secret.
const VAPID_PUBLIC = 'BAIUGIMW0DtxX6YWuexqGRt9YQZhReXWPw318GThrdi8uf5eZsBx2zEQqhK709JlDTRbFuRMXF1O-LvaoT-25IA';
const VAPID_XY = { x: 'AhQYgxbQO3Ffpha57GoZG31hBmFF5dY_DfXwZOGt2Lw', y: 'uf5eZsBx2zEQqhK709JlDTRbFuRMXF1O-LvaoT-25IA' };
const b64uToU8 = (s) => { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); const pad = s.length % 4 ? 4 - (s.length % 4) : 0; const bin = atob(s + '='.repeat(pad)); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; };
const u8ToB64u = (buf) => { const u = new Uint8Array(buf); let s = ''; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const u8concat = (...a) => { let n = 0; for (const x of a) n += x.length; const o = new Uint8Array(n); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const LOG_KEEP = 90 * DAY, LOG_MAX = 5000, EMAILS_PER_DAY = 100;
const STATUSES = ['planned', 'active', 'completed', 'cancelled'];
// Names only. Access is decided by the clearance level, never by this label.
const LABELS = ['Restricted', 'Confidential', 'Secret', 'Top secret'];
// What each operator level may do, until an executive changes it. Index 0 is level 1.
// reach and missionMax are the highest clearance and mission level they can work with.
const POWERS = {
  reach: [2, 3, 4, 5, 5], missionMax: [2, 3, 4, 5, 5], announcements: [1, 1, 1, 1, 1], missions: [1, 1, 1, 1, 1], editOthers: [0, 0, 0, 1, 1],
  signins: [0, 0, 1, 1, 1], chatNames: [0, 0, 1, 1, 1], chatDelete: [0, 0, 1, 1, 1], personnel: [0, 0, 0, 1, 1], addCodes: [0, 0, 0, 0, 1], grant: [2, 3, 4, 5, 5], records: [0, 0, 0, 0, 0], idle: [15, 15, 15, 15, 15],
  chatHide: [1, 1, 1, 1, 1], chatLevels: [0, 0, 1, 1, 1], chatHistory: [1, 1, 1, 1, 1],
  undisclosed: [1, 1, 1, 1, 1], pin: [0, 1, 1, 1, 1], receipts: [1, 1, 1, 1, 1], answer: [1, 1, 1, 1, 1], decide: [1, 1, 1, 1, 1], debrief: [1, 1, 1, 1, 1], join: [1, 1, 1, 1, 1], participants: [0, 1, 1, 1, 1],
  chatRead: [1, 1, 1, 1, 1], chatWrite: [1, 1, 1, 1, 1], message: [1, 1, 1, 1, 1], setClearance: [0, 0, 0, 1, 1], disable: [0, 0, 0, 1, 1],
};
const NUMERIC = ['reach', 'missionMax', 'grant', 'idle'];
const IDLE = [0, 2, 5, 10, 15, 30, 60, 120]; // minutes without activity before signing out; 0 is never
const idleOf = (v) => { if (!IDLE.includes(Number(v))) throw new Refused(400, 'Choose one of the listed times.'); return Number(v); };
// What each clearance level may do, until an executive changes it. Index 0 is level 1.
const PERMS = {
  missions: [1, 1, 1, 1, 1], join: [1, 1, 1, 1, 1], participants: [0, 0, 1, 1, 1], announcements: [1, 1, 1, 1, 1],
  chatRead: [1, 1, 1, 1, 1], chatWrite: [1, 1, 1, 1, 1], chatNames: [0, 0, 0, 1, 1], chatDelete: [0, 0, 0, 0, 0], ask: [1, 1, 1, 1, 1], message: [1, 1, 1, 1, 1], idle: [15, 15, 15, 15, 15],
  chatLevels: [0, 0, 0, 1, 1], chatHistory: [1, 1, 1, 1, 1],
  pastMissions: [1, 1, 1, 1, 1], notes: [1, 1, 1, 1, 1], contact: [1, 1, 1, 1, 1], debriefs: [1, 1, 1, 1, 1], poster: [1, 1, 1, 1, 1], leave: [1, 1, 1, 1, 1],
};
const REQUIRED_FROM = 3; // missions at this level and above are compulsory for the people chosen
// Everything that can be emailed, grouped the way the Email alerts page shows it.
const ALERT_GROUPS = {
  'Emergencies': {
    duress: 'Someone uses a duress code', violation: 'A code is used on another device and gets locked', brute: 'Too many wrong codes from one network',
    lockdown_start: 'Lockdown starts', lockdown_end: 'Lockdown ends',
  },
  'Signing in': {
    personnel_signin: 'Personnel sign in', op_signin: 'An operator signs in', exec_signin: 'An executive signs in', new_network: 'Someone signs in from a network they have not used before',
    vpn: 'Someone signs in through a possible VPN or proxy', vpn_blocked: 'Someone is stopped for using a VPN', signout: 'Someone signs out',
  },
  'Refused sign-ins': {
    wrong_code: 'Wrong code', disabled_code: 'Disabled code', locked_code: 'Locked code is tried again', blocked_network: 'Blocked network', closed: 'Tried during lockdown or maintenance',
  },
  'Devices': {
    device: 'A new device needs your approval', device_approved: 'Device approved', device_refused: 'Device refused', device_removed: 'Device unbound', code_unlocked: 'Code unlocked',
  },
  'Missions': {
    mission_new: 'Mission published', mission_edit: 'Mission edited', mission_delete: 'Mission deleted', join_request: 'Someone asks to join', join_required: 'Someone joins a required mission', join_leave: 'Someone leaves or withdraws',
    join_accept: 'Request accepted', join_decline: 'Request declined', debrief_new: 'Mission completed and debrief filed', debrief_edit: 'Debrief edited', demotion: 'Someone is demoted',
  },
  'Announcements': {
    announcement_new: 'Announcement published', announcement_edit: 'Announcement edited', announcement_delete: 'Announcement deleted', undisclosed: 'An operator posts undisclosed', read: 'Someone acknowledges an announcement',
    ask_question: 'Private question asked', ask_answer: 'Private question answered',
  },
  'Chat and messages': {
    message: 'Someone messages the executives', chat_personnel: 'Personnel write in main chat', chat_operator: 'An operator writes in main chat', chat_hidden: 'An operator writes with their name hidden', chat_delete: 'A chat message is deleted',
    popup_sent: 'Broadcast sent', popup_read: 'Someone acknowledges a broadcast',
  },
  'People': {
    personnel_add: 'Personnel added', personnel_edit: 'Personnel edited', personnel_remove: 'Personnel removed', operator_add: 'Operator added', operator_edit: 'Operator edited', operator_remove: 'Operator removed',
    level_change: 'Anyone\'s level changes', code_change: 'Anyone\'s code changes', access_off: 'Someone\'s access is disabled', access_on: 'Someone\'s access is restored',
  },
  'System': {
    maintenance_start: 'Maintenance starts', maintenance_end: 'Maintenance ends', network_block: 'Network blocked', network_unblock: 'Network unblocked', perms: 'What a level can do is changed, or a custom level is added or removed',
    exec_code: 'Executive code or settings changed', backup: 'Backup downloaded or restored', session_end: 'You sign someone out', alerts_changed: 'Email alerts changed',
  },
};
const ALERTS = Object.assign({}, ...Object.values(ALERT_GROUPS));
// Providers that carry VPN, proxy and server traffic rather than homes and phones, by name and by network number.
const HOSTING = /vpn|proxy|hosting|data ?cent(er|re)|dedicated( server)?|colo(cation)?|\bvps\b|virtual server|\btor\b|\brelay\b|tunnel|cloudflare|fastly|akamai|gcore|stackpath|incapsula|imperva|sucuri|digitalocean|\bovh\b|hetzner|linode|vultr|choopa|constant company|amazon|\baws\b|google cloud|google llc|microsoft|azure|oracle (cloud|corp)|alibaba|aliyun|tencent|m247|datacamp|datapacket|cdn77|mullvad|31173 services|\bnord(vpn|sec|layer)|tefincom|packethub|surfshark|cyberzone|proton ?(ag|vpn)|expressvpn|windscribe|private internet access|\bpia\b|cyberghost|ipvanish|torguard|vyprvpn|hidemyass|purevpn|tunnelbear|hotspot shield|zenmate|atlas ?vpn|mysterium|perfect privacy|hide\.me|strongvpn|ivpn|airvpn|leaseweb|contabo|scaleway|ionos|quadranet|psychz|tzulo|clouvider|performive|gsl networks|hostroyale|hostinger|namecheap|racknerd|nforce|worldstream|serverius|flokinet|njalla|aeza|stark industries|\bxtom\b|\bblix\b|zscaler|frantech|buyvm|terrahost|heficed|sharktech|colocrossing|reliablesite|hostwinds|kamatera|bytevirt|nexeon|privatelayer|latitude\.sh/i;
const HOSTING_ASN = new Set([9009, 60068, 212238, 39351, 136787, 207137, 13335, 209242, 36183, 20940, 54113, 16276, 24940, 14061, 20473, 63949, 16509, 14618, 396982, 8075, 31898, 45102, 62371, 199218, 209103, 51167, 12876, 8100, 40676, 62240, 46562, 203020, 47583, 22612, 210644, 44477, 3214, 50304, 60781, 28753, 30633, 53667, 200651, 62904, 29802, 36352, 55286, 11878, 42831, 35913, 63023, 19318, 46573, 35916, 32505, 25820, 64236, 206092, 212477, 49981, 34665, 43350, 206264, 131199, 197540, 51852, 208046, 210558, 62240, 53667]);
// Which countries each device time zone belongs to, from the public tz database.
const ZONES = new Map('AD Europe/Andorra|AE,OM,RE,SC,TF Asia/Dubai|AF Asia/Kabul|AG America/Antigua|AG,AI,AW,BL,BQ,CA,CW,DM,GD,GP,KN,LC,MF,MS,PR,SX,TT,VC,VG,VI America/Puerto_Rico|AI America/Anguilla|AL Europe/Tirane|AM Asia/Yerevan|AO Africa/Luanda|AO,BJ,CD,CF,CG,CM,GA,GQ,NE,NG Africa/Lagos|AQ Antarctica/Casey Antarctica/Davis Antarctica/DumontDUrville Antarctica/Mawson Antarctica/McMurdo Antarctica/Palmer Antarctica/Rothera Antarctica/South_Pole Antarctica/Syowa Antarctica/Troll Antarctica/Vostok|AQ,FM,PG Pacific/Port_Moresby|AQ,KW,SA,YE Asia/Riyadh|AQ,MY,SG Asia/Singapore Singapore|AQ,NZ NZ Pacific/Auckland|AR America/Argentina/Buenos_Aires America/Argentina/Catamarca America/Argentina/ComodRivadavia America/Argentina/Cordoba America/Argentina/Jujuy America/Argentina/La_Rioja America/Argentina/Mendoza America/Argentina/Rio_Gallegos America/Argentina/Salta America/Argentina/San_Juan America/Argentina/San_Luis America/Argentina/Tucuman America/Argentina/Ushuaia America/Buenos_Aires America/Catamarca America/Cordoba America/Jujuy America/Mendoza America/Rosario|AS,UM Pacific/Pago_Pago Pacific/Samoa US/Samoa|AT Europe/Vienna|AU Antarctica/Macquarie Australia/ACT Australia/Adelaide Australia/Brisbane Australia/Broken_Hill Australia/Canberra Australia/Currie Australia/Darwin Australia/Eucla Australia/Hobart Australia/LHI Australia/Lindeman Australia/Lord_Howe Australia/Melbourne Australia/NSW Australia/North Australia/Perth Australia/Queensland Australia/South Australia/Sydney Australia/Tasmania Australia/Victoria Australia/West Australia/Yancowinna|AU,JP Asia/Tokyo Japan|AW America/Aruba|AX Europe/Mariehamn|AX,FI Europe/Helsinki|AZ Asia/Baku|BA Europe/Sarajevo|BA,HR,ME,MK,RS,SI Europe/Belgrade|BB America/Barbados|BD Asia/Dacca Asia/Dhaka|BE,LU,NL Europe/Brussels|BF Africa/Ouagadougou|BF,CI,GH,GM,GN,IS,ML,MR,SH,SL,SN,TG Africa/Abidjan|BG Europe/Sofia|BH Asia/Bahrain|BH,QA Asia/Qatar|BI Africa/Bujumbura|BI,BW,CD,MW,MZ,RW,ZM,ZW Africa/Maputo|BJ Africa/Porto-Novo|BL America/St_Barthelemy|BM Atlantic/Bermuda|BN Asia/Brunei|BN,MY Asia/Kuching|BO America/La_Paz|BQ America/Kralendijk|BR America/Araguaina America/Bahia America/Belem America/Boa_Vista America/Campo_Grande America/Cuiaba America/Eirunepe America/Fortaleza America/Maceio America/Manaus America/Noronha America/Porto_Acre America/Porto_Velho America/Recife America/Rio_Branco America/Santarem America/Sao_Paulo Brazil/Acre Brazil/DeNoronha Brazil/East Brazil/West|BS America/Nassau|BS,CA America/Montreal America/Nipigon America/Thunder_Bay America/Toronto Canada/Eastern|BT Asia/Thimbu Asia/Thimphu|BW Africa/Gaborone|BY Europe/Minsk|BZ America/Belize|CA America/Atikokan America/Blanc-Sablon America/Cambridge_Bay America/Coral_Harbour America/Creston America/Dawson America/Dawson_Creek America/Edmonton America/Fort_Nelson America/Glace_Bay America/Goose_Bay America/Halifax America/Inuvik America/Iqaluit America/Moncton America/Pangnirtung America/Rainy_River America/Rankin_Inlet America/Regina America/Resolute America/St_Johns America/Swift_Current America/Vancouver America/Whitehorse America/Winnipeg America/Yellowknife Canada/Atlantic Canada/Central Canada/Mountain Canada/Newfoundland Canada/Pacific Canada/Saskatchewan Canada/Yukon|CA,KY,PA America/Panama|CA,US America/Phoenix US/Arizona|CC Indian/Cocos|CC,MM Asia/Rangoon Asia/Yangon|CD Africa/Kinshasa Africa/Lubumbashi|CF Africa/Bangui|CG Africa/Brazzaville|CH,DE,LI Europe/Zurich|CK Pacific/Rarotonga|CL America/Coyhaique America/Punta_Arenas America/Santiago Chile/Continental Chile/EasterIsland Pacific/Easter|CM Africa/Douala|CN Asia/Chongqing Asia/Chungking Asia/Harbin Asia/Kashgar Asia/Shanghai Asia/Urumqi PRC|CO America/Bogota|CR America/Costa_Rica|CU America/Havana Cuba|CV Atlantic/Cape_Verde|CW America/Curacao|CX Indian/Christmas|CX,KH,LA,TH,VN Asia/Bangkok|CY Asia/Famagusta Asia/Nicosia Europe/Nicosia|CZ,SK Europe/Prague|DE Europe/Busingen|DE,DK,NO,SE,SJ Europe/Berlin|DJ Africa/Djibouti|DJ,ER,ET,KE,KM,MG,SO,TZ,UG,YT Africa/Nairobi|DK Europe/Copenhagen|DM America/Dominica|DO America/Santo_Domingo|DZ Africa/Algiers|EC America/Guayaquil Pacific/Galapagos|EE Europe/Tallinn|EG Africa/Cairo Egypt|EH Africa/El_Aaiun|ER Africa/Asmara Africa/Asmera|ES Africa/Ceuta Atlantic/Canary Europe/Madrid|ET Africa/Addis_Ababa|FJ Pacific/Fiji|FK Atlantic/Stanley|FM Pacific/Chuuk Pacific/Kosrae Pacific/Pohnpei Pacific/Ponape Pacific/Truk Pacific/Yap|FM,SB Pacific/Guadalcanal|FO Atlantic/Faeroe Atlantic/Faroe|FR,MC Europe/Paris|GA Africa/Libreville|GB,GG,IM,JE Europe/Belfast Europe/London GB GB-Eire|GD America/Grenada|GE Asia/Tbilisi|GF America/Cayenne|GG Europe/Guernsey|GH Africa/Accra|GI Europe/Gibraltar|GL America/Danmarkshavn America/Godthab America/Nuuk America/Scoresbysund America/Thule|GM Africa/Banjul|GN Africa/Conakry|GP America/Guadeloupe|GQ Africa/Malabo|GR Europe/Athens|GS Atlantic/South_Georgia|GT America/Guatemala|GU,MP Pacific/Guam|GW Africa/Bissau|GY America/Guyana|HK Asia/Hong_Kong Hongkong|HN America/Tegucigalpa|HR Europe/Zagreb|HT America/Port-au-Prince|HU Europe/Budapest|ID Asia/Jakarta Asia/Jayapura Asia/Makassar Asia/Pontianak Asia/Ujung_Pandang|IE Eire Europe/Dublin|IL Asia/Jerusalem Asia/Tel_Aviv Israel|IM Europe/Isle_of_Man|IN Asia/Calcutta Asia/Kolkata|IO Indian/Chagos|IQ Asia/Baghdad|IR Asia/Tehran Iran|IS Atlantic/Reykjavik Iceland|IT,SM,VA Europe/Rome|JE Europe/Jersey|JM America/Jamaica Jamaica|JO Asia/Amman|KG Asia/Bishkek|KH Asia/Phnom_Penh|KI Pacific/Enderbury Pacific/Kanton Pacific/Kiritimati|KI,MH,TV,UM,WF Pacific/Tarawa|KM Indian/Comoro|KN America/St_Kitts|KP Asia/Pyongyang|KR Asia/Seoul ROK|KW Asia/Kuwait|KY America/Cayman|KZ Asia/Almaty Asia/Aqtau Asia/Aqtobe Asia/Atyrau Asia/Oral Asia/Qostanay Asia/Qyzylorda|LA Asia/Vientiane|LB Asia/Beirut|LC America/St_Lucia|LI Europe/Vaduz|LK Asia/Colombo|LR Africa/Monrovia|LS Africa/Maseru|LS,SZ,ZA Africa/Johannesburg|LT Europe/Vilnius|LU Europe/Luxembourg|LV Europe/Riga|LY Africa/Tripoli Libya|MA Africa/Casablanca|MC Europe/Monaco|MD Europe/Chisinau Europe/Tiraspol|ME Europe/Podgorica|MF America/Marigot|MG Indian/Antananarivo|MH Kwajalein Pacific/Kwajalein Pacific/Majuro|MK Europe/Skopje|ML Africa/Bamako Africa/Timbuktu|MN Asia/Choibalsan Asia/Hovd Asia/Ulaanbaatar Asia/Ulan_Bator|MO Asia/Macao Asia/Macau|MP Pacific/Saipan|MQ America/Martinique|MR Africa/Nouakchott|MS America/Montserrat|MT Europe/Malta|MU Indian/Mauritius|MV,TF Indian/Maldives|MW Africa/Blantyre|MX America/Bahia_Banderas America/Cancun America/Chihuahua America/Ciudad_Juarez America/Ensenada America/Hermosillo America/Matamoros America/Mazatlan America/Merida America/Mexico_City America/Monterrey America/Ojinaga America/Santa_Isabel America/Tijuana Mexico/BajaNorte Mexico/BajaSur Mexico/General|MY Asia/Kuala_Lumpur|NA Africa/Windhoek|NC Pacific/Noumea|NE Africa/Niamey|NF Pacific/Norfolk|NI America/Managua|NL Europe/Amsterdam|NO Atlantic/Jan_Mayen Europe/Oslo|NP Asia/Kathmandu Asia/Katmandu|NR Pacific/Nauru|NU Pacific/Niue|NZ NZ-CHAT Pacific/Chatham|OM Asia/Muscat|PE America/Lima|PF Pacific/Gambier Pacific/Marquesas Pacific/Tahiti|PG Pacific/Bougainville|PH Asia/Manila|PK Asia/Karachi|PL Europe/Warsaw Poland|PM America/Miquelon|PN Pacific/Pitcairn|PS Asia/Gaza Asia/Hebron|PT Atlantic/Azores Atlantic/Madeira Europe/Lisbon Portugal|PW Pacific/Palau|PY America/Asuncion|RE Indian/Reunion|RO Europe/Bucharest|RU Asia/Anadyr Asia/Barnaul Asia/Chita Asia/Irkutsk Asia/Kamchatka Asia/Khandyga Asia/Krasnoyarsk Asia/Magadan Asia/Novokuznetsk Asia/Novosibirsk Asia/Omsk Asia/Sakhalin Asia/Srednekolymsk Asia/Tomsk Asia/Ust-Nera Asia/Vladivostok Asia/Yakutsk Asia/Yekaterinburg Europe/Astrakhan Europe/Kaliningrad Europe/Kirov Europe/Moscow Europe/Samara Europe/Saratov Europe/Ulyanovsk Europe/Volgograd W-SU|RU,UA Europe/Simferopol|RW Africa/Kigali|SC Indian/Mahe|SD Africa/Khartoum|SE Europe/Stockholm|SH Atlantic/St_Helena|SI Europe/Ljubljana|SJ Arctic/Longyearbyen|SK Europe/Bratislava|SL Africa/Freetown|SM Europe/San_Marino|SN Africa/Dakar|SO Africa/Mogadishu|SR America/Paramaribo|SS Africa/Juba|ST Africa/Sao_Tome|SV America/El_Salvador|SX America/Lower_Princes|SY Asia/Damascus|SZ Africa/Mbabane|TC America/Grand_Turk|TD Africa/Ndjamena|TF Indian/Kerguelen|TG Africa/Lome|TJ Asia/Dushanbe|TK Pacific/Fakaofo|TL Asia/Dili|TM Asia/Ashgabat Asia/Ashkhabad|TN Africa/Tunis|TO Pacific/Tongatapu|TR Asia/Istanbul Europe/Istanbul Turkey|TT America/Port_of_Spain|TV Pacific/Funafuti|TW Asia/Taipei ROC|TZ Africa/Dar_es_Salaam|UA Europe/Kiev Europe/Kyiv Europe/Uzhgorod Europe/Zaporozhye|UG Africa/Kampala|UM Pacific/Midway Pacific/Wake|US America/Adak America/Anchorage America/Atka America/Boise America/Chicago America/Denver America/Detroit America/Fort_Wayne America/Indiana/Indianapolis America/Indiana/Knox America/Indiana/Marengo America/Indiana/Petersburg America/Indiana/Tell_City America/Indiana/Vevay America/Indiana/Vincennes America/Indiana/Winamac America/Indianapolis America/Juneau America/Kentucky/Louisville America/Kentucky/Monticello America/Knox_IN America/Los_Angeles America/Louisville America/Menominee America/Metlakatla America/New_York America/Nome America/North_Dakota/Beulah America/North_Dakota/Center America/North_Dakota/New_Salem America/Shiprock America/Sitka America/Yakutat Navajo Pacific/Honolulu Pacific/Johnston US/Alaska US/Aleutian US/Central US/East-Indiana US/Eastern US/Hawaii US/Indiana-Starke US/Michigan US/Mountain US/Pacific|UY America/Montevideo|UZ Asia/Samarkand Asia/Tashkent|VA Europe/Vatican|VC America/St_Vincent|VE America/Caracas|VG America/Tortola|VI America/St_Thomas America/Virgin|VN Asia/Ho_Chi_Minh Asia/Saigon|VU Pacific/Efate|WF Pacific/Wallis|WS Pacific/Apia|YE Asia/Aden|YT Indian/Mayotte|ZM Africa/Lusaka|ZW Africa/Harare'.split('|').flatMap((g) => { const [c, ...z] = g.split(' '); return z.map((n) => [n, c.split(',')]); }));
// The time zone comes from the device, so a VPN does not change it. Empty when everything fits together.
function vpnReason(meta) {
  if (meta.country === 'T1') return 'Tor network';
  if (meta.hosting) return `provider ${meta.isp || 'is a known VPN or server network'}`;
  if (!meta.country) return '';
  const home = ZONES.get(meta.tz);
  return !home ? `device hides its time zone (${meta.tz || 'none'})` : home.includes(meta.country) ? '' : `device time zone ${meta.tz} does not belong to ${meta.country}`;
}
// The same EmailJS project SC6 uses. These ids are public by design.
const EMAILJS = { service_id: 'service_f7xdfho', template_id: 'template_me3wdpj', user_id: 'mUmPqMu2UV2nOSa4T' };

const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST, GET, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type', 'Cache-Control': 'no-store' };
const json = (status, data) => new Response(JSON.stringify(data), { status, headers: { ...CORS, 'Content-Type': 'application/json' } });

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const core = env.CORE.get(env.CORE.idFromName('core'));
    if (url.pathname === '/live') return core.fetch(req);
    if (url.pathname !== '/api') return json(200, { name: 'SC Intelligence', version: VERSION });
    if (req.method !== 'POST') return json(405, { error: 'Use POST.' });
    const text = await req.text();
    if (text.length > (url.searchParams.has('restore') ? 25e6 : 40000)) return json(413, { error: 'That is too long to send.' });
    let body;
    try { body = JSON.parse(text); } catch { body = null; }
    if (!body || typeof body !== 'object') return json(400, { error: 'The request could not be read.' });
    const cf = req.cf || {};
    const meta = {
      ip: req.headers.get('CF-Connecting-IP') || 'unknown',
      city: cf.city || '', region: cf.region || '', country: cf.country || '',
      lat: cf.latitude || '', lon: cf.longitude || '',
      isp: cf.asOrganization || '', hosting: HOSTING.test(cf.asOrganization || '') || HOSTING_ASN.has(Number(cf.asn)),
      device: deviceName(req.headers.get('User-Agent') || ''),
    };
    try {
      const r = await core.call(body, meta);
      return json(r.status, r.data);
    } catch (e) {
      console.error(e);
      return json(500, { error: 'The server hit a problem. Try again.' });
    }
  },
};

function deviceName(ua) {
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad|iPod/.test(ua) ? 'iOS'
    : /Mac OS X/.test(ua) ? 'macOS' : /CrOS/.test(ua) ? 'ChromeOS' : /Linux/.test(ua) ? 'Linux' : 'unknown system';
  const br = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /SamsungBrowser/.test(ua) ? 'Samsung Internet'
    : /Firefox|FxiOS/.test(ua) ? 'Firefox' : /Chrome|CriOS/.test(ua) ? 'Chrome' : /Safari/.test(ua) ? 'Safari' : 'Unknown browser';
  return `${br} on ${os}`;
}

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
// IPv6 users can rotate freely inside a /64, so count and block by network.
const ipKey = (ip) => {
  if (!ip.includes(':')) return ip;
  const [head, tail] = ip.toLowerCase().split('::');
  const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  const full = ip.includes('::') ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h;
  return full.slice(0, 4).map((x) => x.replace(/^0+(?=.)/, '')).join(':') + '::/64';
};

const VPN_TEXT = 'You need to turn your VPN off to access this software. Turn off iCloud Private Relay or any proxy too, then try again.';
class Refused extends Error {
  constructor(status, error, extra) { super(error); this.status = status; this.data = { error, ...extra }; }
}
const str = (v, max, label) => {
  const s = typeof v === 'string' ? v.trim() : '';
  if (label && !s) throw new Refused(400, `${label} is empty.`);
  if (s.length > max) throw new Refused(400, `${label || 'That text'} is too long (${max} characters at most).`);
  return s;
};
const level = (v) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1 || n > 5) throw new Refused(400, 'Choose a clearance level from 1 to 5.');
  return n;
};
const codeOf = (v) => {
  const s = str(v, 64, 'The access code');
  if (s.length < 4) throw new Refused(400, 'Access codes need at least 4 characters.');
  return s;
};

const ALL = ['personnel', 'operator', 'executive'], STAFF = ['operator', 'executive'], EXEC = ['executive'];
// action: [roles, power an operator also needs, permission a clearance level also needs]
const MEMBERS = ['personnel', 'operator'];
const RULES = {
  sync: [ALL], signOut: [ALL], switchView: [ALL], seenMessages: [ALL], sendMessage: [['personnel', 'operator'], null, 'message'],
  joinMission: [['personnel', 'operator'], null, 'missions'], leaveMission: [['personnel', 'operator'], null, 'missions'],
  sendChat: [ALL, null, 'chatWrite'], deleteChat: [ALL, null, 'chatDelete'], clearChat: [ALL, null, 'chatDelete'], subscribe: [ALL], unsubscribe: [ALL], addFile: [STAFF], delFile: [STAFF], getFile: [ALL], record: [STAFF, 'records'], missionChat: [ALL], delMissionChat: [ALL], seenMission: [ALL],
  ackAnnouncement: [['personnel'], null, 'announcements'], askPublisher: [['personnel'], null, 'ask'], answerAsk: [STAFF, 'answer'], seenAsks: [ALL],
  saveMission: [STAFF, 'missions'], deleteMission: [STAFF, 'missions'], clearPastMissions: [EXEC], health: [EXEC], setNotices: [EXEC], decideJoin: [STAFF, 'decide'], saveDebrief: [STAFF, 'debrief'],
  saveAnnouncement: [STAFF, 'announcements'], deleteAnnouncement: [STAFF, 'announcements'],
  savePersonnel: [STAFF, 'personnel'], setMaintenance: [EXEC], events: [STAFF, 'signins'],
  decideDevice: [EXEC], resetDevices: [EXEC], unlock: [EXEC], lockCode: [EXEC], setGeofence: [EXEC], demote: [EXEC], setPerms: [EXEC], saveLevel: [EXEC], deleteLevel: [EXEC],
  deletePersonnel: [EXEC], saveOperator: [EXEC], deleteOperator: [EXEC], setLockdown: [EXEC], replyMessage: [EXEC],
  sendPopup: [EXEC], deletePopup: [EXEC], ackPopup: [MEMBERS],
  clearLogs: [EXEC], deleteEvent: [EXEC], setExecCode: [EXEC], setExecIdle: [EXEC], setVpnBlock: [EXEC], backup: [EXEC], restore: [EXEC], setExecName: [EXEC], banIp: [EXEC], unbanIp: [EXEC], endSession: [EXEC],
  saveAlert: [EXEC], deleteAlert: [EXEC], testAlert: [EXEC],
};
const LOG_KIND = { personnel: 'crew', operator: 'ops', executive: 'exec' };

const TABLES = { docs: ['kind', 'id', 'data'], events: ['id', 'kind', 'at', 'data'], msgs: ['id', 'thread', 'mine', 'body', 'at', 'seen'], chat: ['id', 'role', 'uid', 'name', 'body', 'at', 'shown'], asks: ['id', 'post', 'uid', 'mine', 'exec', 'body', 'at', 'seen'] };

export class Core extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS docs(kind TEXT, id TEXT, data TEXT, PRIMARY KEY(kind,id));
      CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, at INTEGER, data TEXT);
      CREATE INDEX IF NOT EXISTS events_kind ON events(kind,id);
      CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, sid TEXT, role TEXT, uid TEXT, exp INTEGER, data TEXT);
      CREATE TABLE IF NOT EXISTS fails(ip TEXT, at INTEGER);
      CREATE TABLE IF NOT EXISTS push(endpoint TEXT PRIMARY KEY, data TEXT);
      CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, mission TEXT, name TEXT, type TEXT, size INTEGER, data TEXT, at INTEGER);
      CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY AUTOINCREMENT, who TEXT, at INTEGER, type TEXT, title TEXT, clearance INTEGER, mission TEXT);
      CREATE TABLE IF NOT EXISTS mchat(id INTEGER PRIMARY KEY AUTOINCREMENT, mission TEXT, role TEXT, uid TEXT, name TEXT, body TEXT, at INTEGER);
      CREATE TABLE IF NOT EXISTS views(mission TEXT, role TEXT, uid TEXT, name TEXT, first INTEGER, last INTEGER, n INTEGER, PRIMARY KEY(mission, role, uid));
      CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY AUTOINCREMENT, thread TEXT, mine INTEGER, body TEXT, at INTEGER, seen INTEGER);
      CREATE TABLE IF NOT EXISTS chat(id INTEGER PRIMARY KEY AUTOINCREMENT, role TEXT, uid TEXT, name TEXT, body TEXT, at INTEGER);
      CREATE TABLE IF NOT EXISTS asks(id INTEGER PRIMARY KEY AUTOINCREMENT, post TEXT, uid TEXT, mine INTEGER, exec INTEGER, body TEXT, at INTEGER, seen INTEGER);
    `);
    try { this.sql.exec('ALTER TABLE chat ADD COLUMN shown INTEGER'); } catch { /* already there */ }
    if (!this.get('config', 'pepper')) this.put('config', 'pepper', randomHex(32));
    for (const a of this.list('alert')) {
      if (a.actions.every((k) => ALERTS[k])) continue;
      const old = { refused: ['wrong_code', 'disabled_code', 'locked_code', 'blocked_network', 'closed', 'brute'], unlocked: ['device_approved', 'device_refused', 'device_removed', 'code_unlocked'], join: ['join_request', 'join_required', 'join_leave', 'join_accept', 'join_decline'], chat: ['chat_personnel', 'chat_operator', 'chat_hidden', 'chat_delete'], security: ['perms', 'exec_code', 'session_end', 'alerts_changed'], ask: ['ask_question', 'ask_answer'], popup: ['popup_sent', 'popup_read'], network: ['network_block', 'network_unblock'], debrief: ['debrief_new', 'debrief_edit'] };
      const { id, ...rest } = a;
      this.put('alert', id, { ...rest, actions: [...new Set(a.actions.flatMap((k) => (ALERTS[k] ? k : old[k] || Object.keys(ALERTS).filter((n) => n.startsWith(k + '_')))))] });
    }
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  // ── storage helpers ──
  get(kind, id) { const r = this.sql.exec('SELECT data FROM docs WHERE kind=? AND id=?', kind, id).toArray()[0]; return r ? JSON.parse(r.data) : null; }
  put(kind, id, v) { this.sql.exec('INSERT OR REPLACE INTO docs VALUES(?,?,?)', kind, id, JSON.stringify(v)); return v; }
  del(kind, id) { this.sql.exec('DELETE FROM docs WHERE kind=? AND id=?', kind, id); }
  list(kind) { return this.sql.exec('SELECT id,data FROM docs WHERE kind=?', kind).toArray().map((r) => ({ ...JSON.parse(r.data), id: r.id })); }
  async hash(purpose, text) {
    this.key ||= await crypto.subtle.importKey('raw', new TextEncoder().encode(this.get('config', 'pepper')), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return hex(await crypto.subtle.sign('HMAC', this.key, new TextEncoder().encode(purpose + ':' + text)));
  }
  log(kind, data) {
    this.sql.exec('INSERT INTO events(kind,at,data) VALUES(?,?,?)', kind, Date.now(), JSON.stringify(data));
    const id = this.sql.exec('SELECT last_insert_rowid() AS id').one().id;
    if (id % 50 === 0) this.sql.exec('DELETE FROM events WHERE at<? OR id<=?', Date.now() - LOG_KEEP, id - LOG_MAX);
  }
  // Everything anyone does is recorded with who, where and on what device. Only executives can read it all.
  act(me, meta, alertKey, action, detail = '') {
    this.log(LOG_KIND[me.role], { role: me.role, who: me.name, action, detail, ...meta });
    this.alert(alertKey, me, `${action}${detail ? `: ${detail}` : ''}`, meta);
  }
  perms() { return { ...PERMS, ...this.get('config', 'perms') }; }
  powers() { return { ...POWERS, ...this.get('config', 'powers') }; }
  // A custom level has its own name and permissions. Its rank (1 to 5) still decides what its people can see.
  custom(role, u) { const l = u?.custom && this.get('level', u.custom); return l && l.role === role ? l : null; }
  // An operator's level decides, plus anything an executive switched on for them personally.
  power(me, p) { return me.uid === 'executive' && me.role !== 'personnel' ? (NUMERIC.includes(p) ? 5 : 1) : me.role === 'executive' ? (NUMERIC.includes(p) ? 5 : 1) : me.role === 'operator' ? (this.custom('operator', me.user)?.rows[p] ?? this.powers()[p][me.user.level - 1]) || (me.user.extra?.includes(p) ? 1 : 0) : 0; }
  // The executive code also opens the other two menus. There it acts as this stand-in with full access.
  person(role, id) { return id === 'executive' && role !== 'executive' ? { name: 'Executive', clearance: 5, level: 5, devices: [], boss: true } : this.get(role, id); }
  // Personnel follow their clearance level's permissions; operators follow their operator level's powers.
  may(me, perm) {
    if (me.uid === 'executive') return true;
    if (me.role === 'operator') return perm in POWERS && perm !== 'missions' && perm !== 'announcements' ? !!this.power(me, perm) : true;
    return !!(this.custom('personnel', me.user)?.rows[perm] ?? this.perms()[perm][me.user.clearance - 1]);
  }
  vpnBlocked(role) { return (this.get('config', 'vpn') || { personnel: 1, operator: 1 })[role]; }
  idleFor(me) {
    return me.uid === 'executive' ? this.get('config', 'execIdle') ?? 15 : (this.custom(me.role, me.user)?.rows.idle ?? (me.role === 'operator' ? this.powers().idle[me.user.level - 1] : this.perms().idle[me.user.clearance - 1]));
  }
  timed(key) {
    const v = this.get('config', key);
    return v && v.on && (!v.until || v.until > Date.now()) ? v : null;
  }
  ping(roles = ALL) {
    for (const ws of this.ctx.getWebSockets()) {
      if (roles.includes(ws.deserializeAttachment()?.role)) { try { ws.send('changed'); } catch { /* closing */ } }
    }
  }
  endSessions(role, uid) { this.sql.exec('DELETE FROM sessions WHERE role=? AND uid=?', role, uid); }

  // ── email alerts ──
  // who: {role, uid, name}. A rule limited to certain people never fires for someone unidentified.
  alert(key, who, text, meta) {
    const keys = [key].flat().filter((k) => ALERTS[k]);
    if (!keys.length) return;
    const actor = who?.uid ? `${who.role}:${who.uid}` : '';
    for (const rule of this.list('alert')) {
      const hit = keys.find((k) => rule.actions.includes(k));
      if (rule.paused || !hit) continue;
      if (rule.people.length && !rule.people.includes(actor)) continue;
      const lines = [text, '', `Who: ${who?.name || 'Unknown'}${who?.role ? ` (${who.role})` : ''}`, `Time: ${new Date().toUTCString()}`];
      if (meta) {
        lines.push(`IP address: ${meta.ip}`, `Location: ${[meta.city, meta.region, meta.country].filter(Boolean).join(', ') || 'Unknown'} (approximate)`,
          `Internet provider: ${meta.isp || 'Unknown'}${meta.hosting ? ' (possible VPN or proxy)' : ''}`, `Device: ${meta.device}`);
      }
      this.ctx.waitUntil(this.email(rule, `SC Intelligence: ${ALERTS[hit]}${who?.name ? ` (${who.name})` : ''}`, lines.join('\n')));
    }
  }
  async email(rule, subject, message) {
    const day = new Date().toISOString().slice(0, 10), used = this.get('config', 'emails');
    const count = used?.day === day ? used.n : 0;
    let result = 'Sent';
    if (count >= EMAILS_PER_DAY) result = `Not sent: the daily limit of ${EMAILS_PER_DAY} emails was reached`;
    else {
      this.put('config', 'emails', { day, n: count + 1 });
      try {
        const r = await fetch(this.env.EMAIL_URL || 'https://api.emailjs.com/api/v1.0/email/send', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ...EMAILJS, ...(this.env.EMAILJS_PRIVATE_KEY ? { accessToken: this.env.EMAILJS_PRIVATE_KEY } : {}), template_params: { to_email: rule.email, subject, message } }),
        });
        if (!r.ok) result = `Not sent: ${(await r.text()).slice(0, 160) || `EmailJS error ${r.status}`}`;
      } catch { result = 'Not sent: EmailJS could not be reached'; }
    }
    const { id, ...now } = { ...this.get('alert', rule.id), id: rule.id };
    if (now.email) { this.put('alert', id, { ...now, last: { at: Date.now(), result } }); this.ping(EXEC); }
    return result;
  }

  // ── live channel: only says "something changed"; the page then asks for what it may see ──
  async fetch(req) {
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('Expected a WebSocket', { status: 426 });
    const token = (req.headers.get('Sec-WebSocket-Protocol') || '').split(',')[1]?.trim() || '';
    const s = this.session(await this.hash('session', token));
    if (!s) return new Response('Signed out', { status: 401 });
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ role: s.role, sid: s.sid });
    this.ping(EXEC);
    return new Response(null, { status: 101, webSocket: client, headers: { 'Sec-WebSocket-Protocol': 'sci' } });
  }
  webSocketMessage() {}
  webSocketClose(ws, code) { try { ws.close(code === 1005 || code === 1006 ? 1000 : code); } catch { /* closed */ } this.ping(EXEC); }

  session(hash) {
    const s = this.sql.exec('SELECT * FROM sessions WHERE hash=?', hash).toArray()[0];
    if (!s || s.exp < Date.now()) return null;
    if (s.role === 'executive') return { ...s, name: 'Executive' };
    const u = this.person(s.role, s.uid);
    const duress = !!JSON.parse(s.data).duress;
    return u && !u.disabled && (duress || !u.locked) ? { ...s, name: u.name, user: u, duress } : null;
  }

  async call(body, meta) {
    try {
      const action = String(body.action || '');
      if (action === 'status') return { status: 200, data: this.status() };
      if (action === 'signIn') return { status: 200, data: await this.signIn(body, meta) };
      if (!Object.hasOwn(RULES, action)) throw new Refused(400, 'Unknown action.');
      const hash = await this.hash('session', String(body.token || ''));
      // Hash codes before checking anything, so no check is stale by the time it is used.
      const codeHash = typeof body.code === 'string' && body.code.trim() ? await this.hash('code', codeOf(body.code)) : null;
      const duressHash = typeof body.duress === 'string' && body.duress.trim() ? await this.hash('code', codeOf(body.duress)) : null;
      const builtIn = this.env.EXEC_CODE ? await this.hash('code', this.env.EXEC_CODE.trim()) : null;
      const me = this.session(hash);
      if (!me) throw new Refused(401, 'Your session has ended. Sign in again.');
      // The page signs out by itself; this covers closed tabs and anyone tampering with the page.
      const idle = this.idleFor(me), info = JSON.parse(me.data), now = Date.now();
      if (idle && now - (info.active || info.at) > (idle + 2) * MIN) { this.sql.exec('DELETE FROM sessions WHERE hash=?', hash); throw new Refused(401, 'You were signed out because nothing happened for a while.'); }
      if ((action !== 'sync' && action !== 'seenMessages' && action !== 'seenAsks' || body.active) && now - (info.active || 0) > 20e3) this.sql.exec('UPDATE sessions SET data=? WHERE hash=?', JSON.stringify({ ...info, active: now }), hash);
      if (me.uid !== 'executive') this.gateOpen(me.role, meta);
      // Switching a VPN on after signing in ends the visit as well.
      if (meta.hosting && me.uid !== 'executive' && !me.duress && !me.user.allowVpn && this.vpnBlocked(me.role)) throw new Refused(403, VPN_TEXT, { vpn: true });
      const [roles, power, perm] = RULES[action];
      if (!roles.includes(me.role)) throw new Refused(403, 'Your role cannot do that.');
      // A duress session looks ordinary, but it only reads level 1 and can change nothing.
      if (me.duress && !['sync', 'signOut', 'seenMessages'].includes(action)) throw new Refused(503, 'The server is busy. Try again in a moment.');
      if (power && !this.power(me, power)) throw new Refused(403, 'Your operator level does not allow that.');
      if (perm && !this.may(me, perm)) throw new Refused(403, 'Your clearance level does not allow that.');
      const data = await this['do_' + action](me, body, meta, { codeHash, duressHash, builtIn, hash });
      return { status: 200, data: data || { ok: true } };
    } catch (e) {
      if (e instanceof Refused) return { status: e.status, data: e.data };
      throw e;
    }
  }

  status() {
    const pick = (v) => (v ? { reason: v.reason, until: v.until || null } : null);
    return { version: VERSION, lockdown: pick(this.timed('lockdown')), maintenance: pick(this.timed('maintenance')), notices: this.get('config', 'notices') || [] };
  }
  gateOpen(role, meta) {
    if (this.get('ban', ipKey(meta.ip))) throw new Refused(403, 'This network has been blocked by an executive.');
    const closed = this.timed('lockdown') ? 'The system is locked down.' : role === 'personnel' && this.timed('maintenance') ? 'The system is under maintenance.' : '';
    if (closed) throw new Refused(423, closed, this.status());
  }

  async signIn(body, meta) {
    const role = ALL.includes(body.role) ? body.role : null;
    meta.tz = typeof body.tz === 'string' ? body.tz.slice(0, 64) : '';
    if (!role) throw new Refused(400, 'Choose an entrance.');
    const codeHash = await this.hash('code', str(body.code, 64, 'The access code'));
    const builtIn = this.env.EXEC_CODE ? await this.hash('code', this.env.EXEC_CODE.trim()) : null;
    const device = await this.hash('device', str(body.device, 100, 'The device id'));
    const token = randomHex(32), tokenHash = await this.hash('session', token);
    // Nothing below awaits, so parallel guesses cannot slip past the attempt limit.
    const now = Date.now(), net = ipKey(meta.ip), known = this.get('known', role + ':' + device);
    let user = null, name = '', duress = false;
    const geo = this.get('config', 'geofence') || [];
    const record = (result) => {
      if (geo.includes(meta.country)) return;
      this.log('signin', { role, who: name, result, ...meta, newDevice: !known, boss: user?.id === 'executive' || undefined });
      const who = { role, uid: user?.id, name };
      let fresh = false;
      if (role !== 'executive' && user && user.id !== 'executive') {
        // One entry per network, however often it is used.
        const seen = this.get('net', net);
        fresh = !seen?.people.includes(`${role}:${user.id}`);
        this.put('net', net, { ip: meta.ip, place: [meta.city, meta.country].filter(Boolean).join(', '), isp: meta.isp, hosting: meta.hosting, last: now, people: [...new Set([...(seen?.people || []), `${role}:${user.id}`])].slice(-30) });
        if (!seen) { const all = this.list('net'); if (all.length > 300) this.del('net', all.sort((a, b) => a.last - b.last)[0].id); }
      }
      if (result === 'granted') {
        const extra = [fresh && 'new_network', meta.hosting && 'vpn'].filter(Boolean);
        this.alert([user.id === 'executive' ? 'exec_signin' : role === 'operator' ? 'op_signin' : 'personnel_signin', ...extra], who, `${name} signed in${known ? '' : ' from a device not seen before'}${fresh ? ', on a network they have not used before' : ''}${meta.hosting ? ', possibly through a VPN or proxy' : ''}`, meta);
      } else if (result === 'waiting for approval') this.alert('device', who, `${name} signed in for the first time. Approve the device to let them in`, meta);
      else if (result === 'duress code') this.alert('duress', who, `${name} signed in with their DURESS CODE and may be under pressure. Their real code is now locked, and the screen they opened only shows level 1 content`, meta);
      else if (result === 'locked: another device') this.alert('violation', who, `${name}'s code was used on a device that is not theirs. The code is now locked until you unlock it`, meta);
      else {
        const key = { 'wrong code': 'wrong_code', 'disabled code': 'disabled_code', 'code is locked': 'locked_code', 'blocked network': 'blocked_network', 'system closed': 'closed', VPN: 'vpn_blocked' }[result];
        // One email per network and reason per window, so guessing cannot flood the inbox.
        const last = this.get('mailed', `${net}|${key}`);
        if (!last || now - last > FAIL_WINDOW) { this.put('mailed', `${net}|${key}`, now); this.alert(key, who, `A ${role} sign-in was refused: ${result}${meta.why ? `, ${meta.why}` : ''}`, meta); }
        if (key === 'wrong_code' && this.sql.exec('SELECT COUNT(*) n FROM fails WHERE ip=?', net).one().n === FAILS_PER_IP) this.alert('brute', who, `${FAILS_PER_IP} wrong codes came from one network. It has to wait before trying again`, meta);
      }
      this.ping(STAFF);
    };
    const boss = codeHash === (this.get('config', 'execHash') || builtIn);
    if (!boss && role !== 'executive' && this.get('ban', net)) { record('blocked network'); this.gateOpen(role, meta); }

    this.sql.exec('DELETE FROM fails WHERE at<?', now - FAIL_WINDOW);
    const lock = this.get('lockout', net);
    if (lock && lock.until > now) throw new Refused(429, `Too many wrong codes. Locked for ${Math.max(1, Math.ceil((lock.until - now) / MIN))} more min.`);
    const everyone = this.sql.exec('SELECT COUNT(*) n FROM fails').one().n;
    if (everyone >= FAILS_GLOBAL && !known) throw new Refused(429, 'Sign-in is paused for new devices after many wrong codes. Try again in 15 min.');

    if (role === 'executive') {
      const expected = this.get('config', 'execHash') || builtIn;
      if (!expected) throw new Refused(503, 'The executive code has not been set up yet. Add the EXEC_CODE secret and deploy again.');
      if (codeHash === expected) { user = { id: 'executive' }; name = 'Executive'; }
    } else {
      user = this.list(role).find((u) => u.hash === codeHash || (u.duress && u.duress === codeHash)) || null;
      duress = !!user && user.hash !== codeHash;
      if (!user && boss) user = { id: 'executive', ...this.person(role, 'executive') };
      name = user?.name || '';
    }
    if (!user || user.disabled) {
      this.sql.exec('INSERT INTO fails VALUES(?,?)', net, now);
      record(user ? 'disabled code' : 'wrong code');
      // Three wrong codes from a network locks it out, starting at one minute and doubling each time.
      if (this.sql.exec('SELECT COUNT(*) c FROM fails WHERE ip=?', net).one().c >= FAILS_PER_IP) {
        const prev = this.get('lockout', net), strikes = ((prev && now - prev.at < LOCK_RESET) ? prev.strikes : 0) + 1;
        this.put('lockout', net, { until: now + Math.min(LOCK_MAX, MIN * 2 ** (strikes - 1)), strikes, at: now });
        this.sql.exec('DELETE FROM fails WHERE ip=?', net);
      }
      throw new Refused(401, 'That code was not accepted.');
    }
    if (role !== 'executive' && user.id !== 'executive') {
      try { this.gateOpen(role, meta); } catch (e) { record('system closed'); throw e; }
      const { id, ...data } = user, why = this.vpnBlocked(role) && !data.allowVpn && !duress && (vpnReason(meta) || (meta.hosting ? 'the connection is a known VPN or server network' : ''));
      if (why) { meta.why = why; record('VPN'); throw new Refused(403, VPN_TEXT, { vpn: true }); }
      if (!duress && data.locked?.by === 'exec') {
        if (data.locked.until && data.locked.until <= now) { delete data.locked; this.put(role, id, data); }
        else { record('code is locked'); throw new Refused(403, data.locked.until ? `This code is locked for ${Math.max(1, Math.ceil((data.locked.until - now) / MIN))} more min.` : 'This code is locked. An executive has to unlock it.'); }
      }
      if (duress) {
        data.locked = { at: now, duress: true, device: meta.device, ip: meta.ip, place: [meta.city, meta.country].filter(Boolean).join(', ') };
        this.put(role, id, data);
        this.endSessions(role, id);
      } else if (data.locked?.duress) {
        record('code is locked');
        throw new Refused(403, 'This code is locked. An executive has to unlock it.');
      } else if (data.bind) {
        // One code, one device. The first device waits for approval; after that any other device locks the code.
        const bound = data.devices.find((d) => d.ok), found = data.devices.find((d) => d.key === device);
        if (data.locked) {
          if (!data.locked.seen?.includes(device)) { data.locked.seen = [...(data.locked.seen || []), device].slice(-20); this.put(role, id, data); record('code is locked'); }
          throw new Refused(403, 'This code is locked because it was used on another device. An executive has to unlock it.');
        }
        if (bound && bound.key !== device) {
          data.locked = { at: now, device: meta.device, ip: meta.ip, place: [meta.city, meta.country].filter(Boolean).join(', '), seen: [device] };
          this.put(role, id, data);
          this.endSessions(role, id);
          record('locked: another device');
          this.pushExec(`${name}'s code was locked after it was used on another device.`);
          this.ping();
          throw new Refused(403, 'This code belongs to another device, so it is now locked. An executive has to unlock it.');
        }
        if (!bound) {
          if (!found) {
            const entry = { key: device, name: meta.device, ip: meta.ip, place: [meta.city, meta.country].filter(Boolean).join(', '), at: now, ok: false };
            data.devices = [...data.devices.slice(-4), entry];
            this.put(role, id, data);
            record('waiting for approval');
            this.pushExec(`${name} needs a new device approved.`);
          }
          throw new Refused(403, 'This device needs to be approved before it can open SC Intelligence.', { pending: true });
        }
      }
      this.put(role, id, { ...data, lastSeen: now });
    }
    const sid = randomHex(6);
    this.sql.exec('DELETE FROM sessions WHERE exp<?', now);
    this.sql.exec('INSERT INTO sessions VALUES(?,?,?,?,?,?)', tokenHash, sid, role, user.id, now + SESSION_MS[user.id === 'executive' ? 'executive' : role],
      JSON.stringify({ at: now, ip: meta.ip, device: meta.device, city: meta.city, country: meta.country, duress }));
    record(duress ? 'duress code' : 'granted');
    if (!duress) { this.put('known', role + ':' + device, { at: now }); this.del('lockout', net); this.sql.exec('DELETE FROM fails WHERE ip=?', net); }
    return { token, role, name, clearance: user.id === 'executive' ? 5 : role === 'personnel' ? user.clearance : user.level };
  }

  // ── what each role may see ──
  do_switchView(me, b, meta, { hash }) {
    if (me.uid !== 'executive') throw new Refused(403, 'Your role cannot do that.');
    const role = ALL.includes(b.role) ? b.role : 'executive';
    this.sql.exec('UPDATE sessions SET role=? WHERE hash=?', role, hash);
    return { role };
  }
  do_sync(me, b, meta) {
    let preview = null;
    if (me.role === 'executive' && b.viewAs && (b.viewAs.role === 'personnel' || b.viewAs.role === 'operator')) {
      const n = Math.min(5, Math.max(1, Number(b.viewAs.level) || 1));
      preview = { role: b.viewAs.role, level: n };
      me = { role: preview.role, uid: 'preview', name: 'Preview', duress: false, user: { id: 'preview', name: 'Preview', clearance: n, level: n } };
    }
    const top = me.role === 'personnel' ? me.user.clearance : this.power(me, 'reach');
    const exec = me.role === 'executive', seen = me.duress ? 1 : top;
    const can = (p) => exec || !!this.power(me, p);
    const people = this.list('personnel'), operators = this.list('operator'), perms = this.perms();
    const histStats = {};
    for (const r of this.sql.exec("SELECT who, type, COUNT(*) n FROM history WHERE type IN ('completed','missed') GROUP BY who, type").toArray()) (histStats[r.who] ||= {})[r.type] = r.n;
    for (const u of people) u.badges = this.badges('personnel:' + u.id, histStats);
    for (const u of operators) u.badges = this.badges('operator:' + u.id, histStats);
    // Only executives ever learn who is behind an undisclosed post.
    const visible = (kind) => this.list(kind).filter((d) => d.clearance <= seen || (me.role === 'operator' && !me.duress && (d.byId === me.uid || d.reqOperators?.includes(me.uid)))).map(({ by, byId, ...d }) => ({
      ...d, by: !d.disclose ? 'Unknown operator' : this.may(me, 'poster') ? by : 'An operator', ...(this.may(me, 'notes') ? {} : { notes: '' }), ...(this.may(me, 'contact') ? {} : { contact: '' }), ...(exec ? { realBy: by } : {}),
      ...(me.role === 'personnel' ? {} : { editable: !me.duress && (exec || byId === me.uid || (can('editOthers') && d.clearance <= top)), own: !me.duress && byId === me.uid }),
    }));
    const out = {
      ...this.status(), me: { role: me.role, name: me.name, clearance: top, level: me.user?.level, custom: this.custom(me.role, me.user)?.name, boss: me.uid === 'executive' || undefined, chatName: me.uid === 'executive' ? this.execName() : me.name, canHide: me.uid === 'executive' || !!this.power(me, 'chatHide'), idle: this.idleFor(me), powers: Object.fromEntries(Object.keys(POWERS).map((p) => [p, this.power(me, p)])), can: Object.fromEntries(Object.keys(PERMS).map((p) => [p, this.may(me, p)])) },
      missions: this.may(me, 'missions') ? visible('mission').filter((m) => ['planned', 'active'].includes(m.status) || this.may(me, 'pastMissions')).map((m) => this.missionView(me, m, people, operators)).sort((a, b) => b.updated - a.updated) : [],
      announcements: this.may(me, 'announcements') ? visible('announcement').map((a) => this.askView(me, a, people)).sort((a, b) => b.pinned - a.pinned || b.at - a.at) : [],
      chat: this.may(me, 'chatRead') && !me.duress ? this.chatView(me) : [],
    };
    // Same menu as always, with nothing real behind it.
    if (me.duress) return { ...out, ...(can('missions') ? { operatorNames: [] } : {}), ...(can('personnel') ? { personnel: [] } : {}), messages: [], unread: 0 };
    if (can('missions')) out.operatorNames = operators.map((o) => ({ id: o.id, name: o.name, level: o.level }));
    const byName = (a, b) => a.name.localeCompare(b.name), noHash = ({ hash, duress, ...p }) => ({ ...p, hasDuress: !!duress, customName: p.custom && this.get('level', p.custom)?.name });
    // Operators manage people without seeing where they sign in from or why a code is locked.
    if (can('personnel')) out.personnel = people.map(exec ? noHash : (p) => ({ id: p.id, name: p.name, clearance: p.clearance, customName: p.custom && this.get('level', p.custom)?.name, disabled: p.disabled, bind: p.bind, lastSeen: p.lastSeen, badges: p.badges, locked: p.locked ? true : undefined, devices: p.devices.filter((d) => d.ok).map((d) => ({ ok: true, name: d.name })) })).sort(byName);
    if (!exec) {
      out.popups = me.uid === 'executive' ? [] : this.list('popup').filter((p) => this.popupFor(p, me.role, me.user, me.uid) && !(this.get('reads', p.id) || {})[`${me.role}:${me.uid}`]).sort((a, b) => a.at - b.at).map((p) => ({ id: p.id, title: p.title, body: p.body, emergency: p.emergency, at: p.at }));
      out.messages = this.thread(me.role + ':' + me.uid);
      out.unread = out.messages.filter((m) => !m.mine && !m.seen).length;
      if (preview) out.preview = preview;
      return out;
    }
    const online = new Set(this.ctx.getWebSockets().map((w) => w.deserializeAttachment()?.sid));
    out.operators = operators.map(noHash).sort(byName);
    out.sessions = this.sql.exec('SELECT * FROM sessions WHERE exp>? ORDER BY exp DESC', Date.now()).toArray().map((s) => ({
      sid: s.sid, role: s.role, name: this.person(s.role, s.uid)?.name || 'Executive', online: online.has(s.sid), mine: s.sid === me.sid, ...JSON.parse(s.data),
    }));
    out.threads = this.sql.exec('SELECT thread, MAX(id) last, SUM(CASE WHEN mine=1 AND seen=0 THEN 1 ELSE 0 END) unread FROM msgs GROUP BY thread ORDER BY last DESC').toArray().map((t) => {
      const [role, id] = t.thread.split(':'), u = this.person(role, id);
      return { id: t.thread, role, name: u?.name || 'Removed account', clearance: u?.clearance, gone: !u, unread: t.unread, messages: this.thread(t.thread) };
    });
    out.unread = out.threads.reduce((n, t) => n + t.unread, 0);
    if (exec) out.geofence = this.get('config', 'geofence') || [];
    if (exec) out.notices = this.get('config', 'notices') || [];
    out.networks = this.list('net').sort((a, b) => b.last - a.last).map((n) => ({
      id: n.id, ip: n.ip, place: n.place, isp: n.isp, hosting: n.hosting, last: n.last, blocked: !!this.get('ban', n.id), mine: n.id === ipKey(meta.ip),
      people: n.people.map((k) => { const [role, id] = k.split(':'), u = this.get(role, id); return u && { role, name: u.name, code: u.code, disabled: u.disabled }; }).filter(Boolean),
    }));
    out.bans = this.list('ban').sort((a, b) => b.at - a.at);
    out.alerts = this.list('alert').sort((a, b) => a.at - b.at);
    out.alertGroups = ALERT_GROUPS;
    out.perms = perms;
    out.vpnBlock = this.get('config', 'vpn') || { personnel: 1, operator: 1 };
    out.powers = this.powers();
    out.levels = this.list('level').sort((a, b) => a.rank - b.rank || a.name.localeCompare(b.name));
    out.recent = this.sql.exec('SELECT * FROM events ORDER BY id DESC LIMIT 12').toArray().map((e) => ({ ...JSON.parse(e.data), id: e.id, at: e.at, kind: e.kind }));
    const everyone = [...people.map((u) => ['personnel', u]), ...operators.map((u) => ['operator', u])];
    out.popups = this.list('popup').sort((a, b) => b.at - a.at).map((p) => {
      const reads = this.get('reads', p.id) || {}, to = everyone.filter(([role, u]) => !u.disabled && this.popupFor(p, role, u, u.id));
      return { ...p, readBy: to.filter(([role, u]) => reads[`${role}:${u.id}`]).map(([, u]) => u.name), notRead: to.filter(([role, u]) => !reads[`${role}:${u.id}`]).map(([, u]) => u.name) };
    });
    out.customCode = !!this.get('config', 'execHash');
    return out;
  }
  popupFor(p, role, u, uid) {
    if (u.at > p.at) return false; // they joined after it was sent
    return p.to === 'all' || p.to === role || (p.to === 'some' && p.people.includes(`${role}:${uid}`));
  }
  mustJoin(m, role, id, clearance) {
    return m.level >= REQUIRED_FROM && (role === 'operator' ? m.reqOperators.includes(id) : m.reqLevels.includes(clearance));
  }
  missionView(me, m, people, operators) {
    const joins = this.get('join', m.id) || {}, mine = joins[`${me.role}:${me.uid}`];
    const { reqOperators, demoted, debrief, ...out } = m;
    if (debrief && this.may(me, 'debriefs') && (m.editable || debrief.clearance <= (me.duress ? 1 : me.role === 'personnel' ? me.user.clearance : this.power(me, 'reach')))) out.debrief = debrief;
    // Private questions to the operator who posted the mission.
    if (!me.duress) { const post = { key: 'm:' + m.id, by: m.by };
      if (me.role === 'personnel') Object.assign(out, this.askData(me, post));
      else if (m.editable && this.may(me, 'answer')) Object.assign(out, this.askData(me, post)); }
    if (me.role !== 'executive') Object.assign(out, { must: this.mustJoin(m, me.role, me.uid, me.user.clearance), joined: mine?.state || null });
    const going = Object.entries(joins).filter(([key]) => this.person(...key.split(':')));
    out.seats = { cap: m.cap || 0, taken: going.filter(([, j]) => j.state === 'joined' || j.state === 'requested').length };
    out.files = this.sql.exec('SELECT id,name,type,size FROM files WHERE mission=?', m.id).toArray();
    const seat = me.duress ? null : this.inMission(me, m);
    if (seat === 'owner') out.seen = this.sql.exec('SELECT role, name, first, last, n FROM views WHERE mission=? ORDER BY last DESC', m.id).toArray();
    if (seat) {
      out.chatOpen = !['completed', 'cancelled'].includes(m.status);
      out.chat = this.sql.exec('SELECT id,role,uid,name,body,at FROM mchat WHERE mission=? ORDER BY id', m.id).toArray().map((c) => ({
        id: c.id, role: c.role, name: c.name, body: c.body, at: c.at, mine: c.role === me.role && c.uid === me.uid, canDel: seat === 'owner' || (c.role === me.role && c.uid === me.uid),
      }));
    }
    if (m.editable) {
      // The publisher gets who they are and what they wrote; where they signed from is for executives.
      out.reqOperators = reqOperators;
      out.roster = going.map(([key, { ip, place, device, ...j }]) => { const u = this.person(...key.split(':')); return { ...j, key, role: key.split(':')[0], name: u.name, clearance: u.clearance, level: u.level, ...(me.role === 'executive' ? { ip, place, device } : {}) }; });
      const absent = (role, list) => list.filter((u) => !u.disabled && (role === 'operator' || u.clearance >= m.clearance) && this.mustJoin(m, role, u.id, u.clearance) && joins[`${role}:${u.id}`]?.state !== 'joined')
        .map((u) => ({ key: `${role}:${u.id}`, role, name: u.name, clearance: u.clearance, level: u.level, demoted: !!demoted?.includes(`${role}:${u.id}`) }));
      out.missing = [...absent('personnel', people), ...absent('operator', operators)];
      // Someone demoted below the mission can no longer be expected to see it, but the record stays.
      for (const key of demoted || []) { const u = this.get(...key.split(':')); if (u && !out.missing.some((x) => x.key === key)) out.missing.push({ key, role: key.split(':')[0], name: u.name, clearance: u.clearance, level: u.level, demoted: true }); }
    } else if (this.may(me, 'participants') && !me.duress) out.going = going.filter(([, j]) => j.state === 'joined').map(([key]) => this.person(...key.split(':')).name);
    return out;
  }
  // Questions and read receipts: each person sees only their own; the publisher and executives see all of them.
  askView(me, a, people) {
    if (me.duress) return me.role === 'personnel' ? { ...a, asks: [], acked: true } : a;
    const reads = this.get('reads', a.id) || {}, post = { key: a.id, by: a.by };
    if (me.role === 'personnel') return { ...a, acked: !!reads[me.uid], ...this.askData(me, post) };
    if (!a.own && me.role !== 'executive') return a;
    const audience = people.filter((p) => !p.disabled && p.clearance >= a.clearance);
    return { ...a, ...(this.power(me, 'receipts') ? { readBy: audience.filter((p) => reads[p.id]).map((p) => p.name), notRead: audience.filter((p) => !reads[p.id]).map((p) => p.name) } : {}),
      ...this.askData(me, post, this.power(me, 'answer')) };
  }
  execName() { return this.get('config', 'execName') || 'Puro'; }
  // Everyone sees the role. Personnel names depend on the reader's level; operators and executives
  // decide for themselves, and a name they hide reaches nobody except executives.
  // The private question thread shared by announcements and missions.
  askData(me, post, answer = true) {
    const line = (m) => ({ id: m.id, body: m.body, at: m.at, seen: !!m.seen, mine: !!m.mine, from: m.mine ? null : m.exec ? 'Executive' : post.by });
    if (me.role === 'personnel') return { asks: this.sql.exec('SELECT * FROM asks WHERE post=? AND uid=? ORDER BY id', post.key, me.uid).toArray().map(line) };
    if (!answer) return { threads: [] };
    const threads = {};
    for (const m of this.sql.exec('SELECT * FROM asks WHERE post=? ORDER BY id', post.key).toArray()) (threads[m.uid] ||= []).push(line(m));
    return { threads: Object.entries(threads).map(([uid, messages]) => { const u = this.person('personnel', uid); return { uid, name: u?.name || 'Removed account', clearance: u?.clearance, gone: !u, messages }; }) };
  }
  // Resolve an announcement or a mission the current person may write about.
  askPost(me, kind, id) {
    if (kind === 'mission') {
      const m = this.get('mission', String(id));
      if (!m || !this.may(me, 'missions') || (me.role === 'personnel' && m.clearance > me.user.clearance)) throw new Refused(404, 'That mission is not available.');
      return { post: m, key: 'm:' + id };
    }
    return { post: this.announcementFor(me, id), key: String(id) };
  }
  chatView(me) {
    const exec = me.role === 'executive', names = this.may(me, 'chatNames'), levels = this.may(me, 'chatLevels'), del = this.may(me, 'chatDelete');
    const since = this.may(me, 'chatHistory') ? 0 : Date.now() - DAY;
    return this.sql.exec('SELECT * FROM chat WHERE at>=? ORDER BY id DESC LIMIT 200', since).toArray().reverse().map((c) => {
      const mine = c.uid === me.uid && (c.role === me.role || c.uid === 'executive'), staff = c.role !== 'personnel', u = c.role === 'executive' ? { name: this.execName() } : this.get(c.role, c.uid);
      const see = exec || mine || (staff ? !!c.shown : names);
      return { id: c.id, at: c.at, body: c.body, mine, role: c.role, name: see ? u?.name || c.name : null, ...(see && c.role !== 'executive' && (exec || levels) ? { level: u?.level || u?.clearance } : {}),
        ...((exec || mine) && staff && !c.shown ? { hidden: true } : {}), ...(del && (exec || c.role !== 'executive') ? { canDelete: true } : {}) };
    });
  }
  thread(id) {
    return this.sql.exec('SELECT id,mine,body,at,seen FROM msgs WHERE thread=? ORDER BY id DESC LIMIT 200', id).toArray().reverse().map((m) => ({ ...m, mine: !!m.mine, seen: !!m.seen }));
  }
  guardExec(aux) { if (!aux || aux.codeHash !== (this.get('config', 'execHash') || aux.builtIn)) throw new Refused(403, 'Enter your executive code to confirm this action.'); }
  badges(key, stats) {
    const s = stats[key] || {}, done = s.completed || 0, missed = s.missed || 0, out = [];
    if (done >= 25) out.push('25+ missions');
    else if (done >= 10) out.push('10+ missions');
    else if (done >= 5) out.push('5 missions');
    else if (done >= 1) out.push(done + (done > 1 ? ' missions' : ' mission'));
    if (done >= 3 && missed === 0) out.push('Never missed');
    if (missed >= 3) out.push('Missed ' + missed);
    return out;
  }
  do_clearLogs(me, b, meta, aux) {
    this.guardExec(aux);
    if (b && b.kind === 'signin' && b.role) this.sql.exec("DELETE FROM events WHERE kind='signin' AND json_extract(data,'$.role')=?", b.role);
    else if (b && b.kind === 'signin') this.sql.exec("DELETE FROM events WHERE kind='signin'");
    else this.sql.exec('DELETE FROM events');
    this.ping(EXEC);
  }
  do_setNotices(me, b, meta) {
    const list = (Array.isArray(b.notices) ? b.notices : []).map((s) => String(s).replace(/\s+/g, ' ').trim().slice(0, 300)).filter(Boolean).slice(0, 20);
    this.put('config', 'notices', list);
    this.act(me, meta, null, 'Changed the entrance messages', list.length ? `${list.length} message${list.length > 1 ? 's' : ''}` : 'none');
    this.ping(EXEC);
  }
  do_setGeofence(me, b, meta) {
    const list = [...new Set((Array.isArray(b.countries) ? b.countries : []).map((c) => String(c).toUpperCase().replace(/[^A-Z]/g, '').slice(0, 2)).filter((c) => c.length === 2))].slice(0, 80);
    this.put('config', 'geofence', list);
    this.act(me, meta, null, 'Changed geofenced countries', list.join(', ') || 'none');
    this.ping(EXEC);
  }
  // ── Web Push notifications ──
  do_subscribe(me, b) {
    const s = b.sub || b;
    if (!s || !s.endpoint || !s.keys || !s.keys.p256dh || !s.keys.auth) throw new Refused(400, 'That subscription is not valid.');
    const data = { endpoint: String(s.endpoint).slice(0, 1200), p256dh: s.keys.p256dh, auth: s.keys.auth, role: me.role, uid: me.uid, clearance: me.role === 'personnel' ? (me.user?.clearance || 1) : 5 };
    this.sql.exec('INSERT OR REPLACE INTO push(endpoint,data) VALUES(?,?)', data.endpoint, JSON.stringify(data));
    return { ok: true };
  }
  do_unsubscribe(me, b) { if (b.endpoint) this.sql.exec('DELETE FROM push WHERE endpoint=?', String(b.endpoint)); return { ok: true }; }
  async hkdf(salt, ikm, info, len) {
    const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, len * 8));
  }
  async vapidAuth(endpoint) {
    const d = this.env.VAPID_PRIVATE_KEY; if (!d) return null;
    const key = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', d, x: VAPID_XY.x, y: VAPID_XY.y, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const te = new TextEncoder(), enc = (o) => u8ToB64u(te.encode(JSON.stringify(o)));
    const jwt = enc({ typ: 'JWT', alg: 'ES256' }) + '.' + enc({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: this.env.VAPID_SUBJECT || 'mailto:sc-intelligence@example.com' });
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, te.encode(jwt));
    return { jwt: jwt + '.' + u8ToB64u(sig), key: VAPID_PUBLIC };
  }
  async encryptPush(sub, text) {
    const te = new TextEncoder(), uaPub = b64uToU8(sub.p256dh), auth = b64uToU8(sub.auth), salt = crypto.getRandomValues(new Uint8Array(16));
    const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
    const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, eph.privateKey, 256));
    const ikm = await this.hkdf(auth, ecdh, u8concat(te.encode('WebPush: info\0'), uaPub, asPub), 32);
    const cek = await this.hkdf(salt, ikm, te.encode('Content-Encoding: aes128gcm\0'), 16);
    const nonce = await this.hkdf(salt, ikm, te.encode('Content-Encoding: nonce\0'), 12);
    const aes = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aes, u8concat(te.encode(text), new Uint8Array([2]))));
    return u8concat(salt, new Uint8Array([0, 0, 16, 0]), new Uint8Array([65]), asPub, ct);
  }
  async pushOne(sub, payload) {
    try {
      const auth = await this.vapidAuth(sub.endpoint); if (!auth) return;
      const body = await this.encryptPush(sub, JSON.stringify(payload));
      const r = await fetch(sub.endpoint, { method: 'POST', headers: { TTL: '86400', 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', Authorization: `vapid t=${auth.jwt}, k=${auth.key}` }, body });
      if (r.status === 404 || r.status === 410) this.sql.exec('DELETE FROM push WHERE endpoint=?', sub.endpoint);
    } catch { /* best effort, never block publishing */ }
  }
  pushNew(kind, title, clearance) {
    if (!this.env.VAPID_PRIVATE_KEY) return;
    const subs = this.sql.exec('SELECT data FROM push').toArray().map((r) => JSON.parse(r.data)).filter((s) => s.role === 'personnel' && (s.clearance || 1) >= clearance);
    if (!subs.length) return;
    const payload = { title: kind === 'mission' ? 'New mission' : 'New announcement', body: String(title).slice(0, 120), url: './' };
    this.ctx.waitUntil(Promise.all(subs.map((s) => this.pushOne(s, payload))));
  }
  pushExec(body) {
    if (!this.env.VAPID_PRIVATE_KEY) return;
    const subs = this.sql.exec('SELECT data FROM push').toArray().map((r) => JSON.parse(r.data)).filter((s) => s.role === 'executive');
    if (subs.length) this.ctx.waitUntil(Promise.all(subs.map((s) => this.pushOne(s, { title: 'SC Intelligence', body: String(body).slice(0, 140), url: './' }))));
  }
  pushMission(m, title, body) {
    if (!this.env.VAPID_PRIVATE_KEY) return;
    const subs = this.sql.exec('SELECT data FROM push').toArray().map((r) => JSON.parse(r.data)).filter((s) => (s.role === 'personnel' && Array.isArray(m.reqLevels) && m.reqLevels.includes(s.clearance)) || (s.role === 'operator' && Array.isArray(m.reqOperators) && m.reqOperators.includes(s.uid)));
    if (subs.length) this.ctx.waitUntil(Promise.all(subs.map((s) => this.pushOne(s, { title, body: String(body).slice(0, 140), url: './' }))));
  }
  scheduleReminders() {
    try {
      const now = Date.now(); let soonest = null;
      for (const m of this.list('mission')) { if (!m.starts || m.remindedAt || m.status === 'done') continue; const at = m.starts - HOUR; if (at > now && (soonest === null || at < soonest)) soonest = at; }
      if (soonest) this.ctx.storage.setAlarm(soonest); else this.ctx.storage.deleteAlarm();
    } catch { /* alarms are best effort */ }
  }
  async alarm() {
    const now = Date.now();
    for (const m of this.list('mission')) {
      if (!m.starts || m.remindedAt || m.starts <= now || m.status === 'done') continue;
      if (now >= m.starts - HOUR) { this.pushMission(m, 'Mission starting soon', `${m.title} starts within the hour.`); this.put('mission', m.id, { ...m, remindedAt: now }); }
    }
    this.scheduleReminders();
    this.ping();
  }
  do_deleteEvent(me, b) { this.sql.exec('DELETE FROM events WHERE id=?', Number(b.id)); this.ping(EXEC); }
  do_events(me, b) {
    // Operators can only review personnel sign-ins. Everything else is for executives.
    const exec = me.role === 'executive', kind = ['all', 'signin', 'ops', 'exec', 'crew'].includes(b.kind) ? b.kind : 'signin';
    if (!exec && kind !== 'signin') throw new Refused(403, 'Only executives can open that log.');
    const role = exec ? (ALL.includes(b.role) ? b.role : null) : 'personnel';
    const where = ['id<?'], args = [Number(b.before) || Number.MAX_SAFE_INTEGER];
    if (kind !== 'all') { where.push('kind=?'); args.push(kind); }
    if (role) { where.push("json_extract(data,'$.role')=?"); args.push(role); }
    const rows = this.sql.exec(`SELECT * FROM events WHERE ${where.join(' AND ')} ORDER BY id DESC LIMIT 101`, ...args).toArray();
    return { more: rows.length > 100, events: rows.slice(0, 100).map((r) => {
      const e = { ...JSON.parse(r.data), id: r.id, at: r.at, kind: r.kind };
      if (exec) return e;
      // A duress sign-in looks ordinary, and the executive's own details never show to operators.
      if (e.result === 'duress code') e.result = 'granted';
      if (e.boss) return { id: e.id, at: e.at, kind: e.kind, role: e.role, who: 'Executive', result: e.result };
      return e;
    }) };
  }

  // ── everyone ──
  do_signOut(me, b, meta, { hash }) { this.sql.exec('DELETE FROM sessions WHERE hash=?', hash); this.act(me, meta, 'signout', 'Signed out'); this.ping(EXEC); }
  openMission(me, id) {
    const m = this.get('mission', String(id));
    if (!m || (me.role === 'personnel' && m.clearance > me.user.clearance) || (me.role === 'operator' && m.clearance > this.power(me, 'reach') && m.byId !== me.uid && !m.reqOperators.includes(me.uid))) throw new Refused(404, 'That mission is not available.');
    if (!['planned', 'active'].includes(m.status)) throw new Refused(400, 'That mission is already finished.');
    return m;
  }
  do_joinMission(me, b, meta) {
    const m = this.openMission(me, b.id), must = this.mustJoin(m, me.role, me.uid, me.user.clearance), key = `${me.role}:${me.uid}`;
    if (!must && !this.may(me, 'join')) throw new Refused(403, 'Your clearance level does not allow that.');
    const joins = this.get('join', String(b.id)) || {};
    if (joins[key] && joins[key].state !== 'declined') throw new Refused(409, 'You already answered this mission.');
    if (joins[key] && !must) throw new Refused(403, 'Your request was declined.');
    if (!must && m.cap && Object.values(joins).filter((j) => j.state === 'joined' || j.state === 'requested').length >= m.cap) throw new Refused(409, 'This mission is full.');
    joins[key] = { state: must ? 'joined' : 'requested', note: str(b.note, 500), at: Date.now(), ip: meta.ip, place: [meta.city, meta.country].filter(Boolean).join(', '), device: meta.device };
    this.put('join', String(b.id), joins);
    this.hist(key, must ? 'joined' : 'requested', m.title, m.clearance, m.id);
    this.act(me, meta, must ? 'join_required' : 'join_request', must ? 'Joined a required mission' : 'Asked to join a mission', m.title + (joins[key].note ? `. Note: ${joins[key].note}` : ''));
    this.ping();
  }
  do_leaveMission(me, b, meta) {
    const m = this.openMission(me, b.id), key = `${me.role}:${me.uid}`, joins = this.get('join', String(b.id)) || {};
    if (!joins[key] || joins[key].state === 'declined') return;
    if (joins[key].state === 'joined' && !this.may(me, 'leave')) throw new Refused(403, 'Your clearance level cannot leave a mission after joining.');
    if (this.mustJoin(m, me.role, me.uid, me.user.clearance)) throw new Refused(403, 'This mission is required, so you cannot leave it.');
    delete joins[key];
    this.put('join', String(b.id), joins);
    this.hist(key, 'left', m.title, m.clearance, m.id);
    this.act(me, meta, 'join_leave', 'Left a mission', m.title);
    this.ping();
  }
  do_decideJoin(me, b, meta) {
    const m = this.owned(me, 'mission', b.id), joins = this.get('join', String(b.id)) || {}, j = Object.hasOwn(joins, String(b.key)) ? joins[b.key] : null;
    if (!j) throw new Refused(404, 'That request is no longer there.');
    j.state = b.accept ? 'joined' : 'declined';
    this.put('join', String(b.id), joins);
    this.hist(String(b.key), b.accept ? 'accepted' : 'declined', m.title, m.clearance, m.id);
    this.act(me, meta, b.accept ? 'join_accept' : 'join_decline', b.accept ? 'Mission request accepted' : 'Mission request declined', `${this.person(...b.key.split(':'))?.name || 'Removed account'}, ${m.title}`);
    this.ping();
  }
  do_saveDebrief(me, b, meta) {
    const m = this.owned(me, 'mission', b.id), now = Date.now(), see = level(b.clearance), reach = this.power(me, 'reach');
    if (see > reach) throw new Refused(403, `Your operator level can only file up to clearance ${reach}.`);
    const outcome = ['Success', 'Partial success', 'Failed'].includes(b.outcome) ? b.outcome : 'Success';
    if (m.status !== 'completed' && m.status !== 'cancelled') {
      const done = this.get('join', String(b.id)) || {};
      for (const [key, j] of Object.entries(done)) if (j.state === 'joined' && this.person(...key.split(':'))) this.hist(key, 'completed', m.title, m.clearance, m.id);
      if (m.level >= REQUIRED_FROM) for (const [role, list] of [['personnel', this.list('personnel')], ['operator', this.list('operator')]]) for (const u of list) if (!u.disabled && (role === 'operator' || u.clearance >= m.clearance) && this.mustJoin(m, role, u.id, u.clearance) && done[`${role}:${u.id}`]?.state !== 'joined') this.hist(`${role}:${u.id}`, 'missed', m.title, m.clearance, m.id);
    }
    this.put('mission', String(b.id), { ...m, status: m.status === 'cancelled' ? 'cancelled' : 'completed', updated: now, debrief: { outcome, body: str(b.body, 8000, 'The report'), clearance: see, at: now } });
    this.act(me, meta, m.debrief ? 'debrief_edit' : 'debrief_new', m.debrief ? 'Debrief edited' : 'Mission completed, debrief filed', `${m.title}: ${outcome} (clearance ${see})`);
    this.ping();
  }
  do_demote(me, b, meta) {
    const key = String(b.key), [role, uid] = key.split(':'), m = this.get('mission', String(b.id));
    const u = ['personnel', 'operator'].includes(role) ? this.get(role, uid || '') : null, f = role === 'operator' ? 'level' : 'clearance';
    if (!m || !u) throw new Refused(404, 'That person or mission no longer exists.');
    if (m.demoted?.includes(key)) throw new Refused(409, 'They were already demoted for this mission.');
    if (!this.mustJoin(m, role, uid, u.clearance) || (this.get('join', String(b.id)) || {})[key]?.state === 'joined') throw new Refused(400, 'That person was not required to join, or already did.');
    if (u[f] === 1) throw new Refused(400, `${u.name} is already at level 1.`);
    const from = u[f];
    u[f] = Math.max(1, from - (m.demote || 1));
    delete u.custom; // a demotion moves them to the normal level below
    this.put(role, uid, u);
    this.put('mission', String(b.id), { ...m, demoted: [...(m.demoted || []), key] });
    this.hist(key, 'demoted', `${m.title} (level ${from} to ${u[f]})`, m.clearance, m.id);
    this.act(me, meta, ['demotion', 'level_change'], `${role === 'operator' ? 'Operator' : 'Personnel'} demoted`, `${u.name}, level ${from} to ${u[f]}, for missing ${m.title}`);
    this.ping();
  }
  do_sendChat(me, b, meta) {
    const body = str(b.body, 1000, 'The message'), role = me.uid === 'executive' ? 'executive' : me.role;
    const shown = role === 'personnel' ? null : role === 'operator' && !this.power(me, 'chatHide') ? 1 : b.show ? 1 : 0;
    if (!this.may(me, 'chatRead')) throw new Refused(403, 'Your clearance level does not allow that.');
    if (this.sql.exec('SELECT COUNT(*) n FROM chat WHERE role=? AND uid=? AND at>?', role, me.uid, Date.now() - MIN).one().n >= 20) throw new Refused(429, 'You are sending messages too quickly. Wait a minute.');
    this.sql.exec('INSERT INTO chat(role,uid,name,body,at,shown) VALUES(?,?,?,?,?,?)', role, me.uid, role === 'executive' ? this.execName() : me.name, body, Date.now(), shown);
    this.sql.exec('DELETE FROM chat WHERE id<=(SELECT MAX(id) FROM chat)-2000');
    this.act(me, meta, role === 'executive' ? null : role === 'personnel' ? 'chat_personnel' : ['chat_operator', ...(shown === 0 ? ['chat_hidden'] : [])], shown === 0 ? 'Wrote in main chat with their name hidden' : 'Wrote in main chat', body);
    this.ping();
  }
  do_deleteChat(me, b, meta) {
    const c = this.sql.exec('SELECT * FROM chat WHERE id=?', Number(b.id) || 0).toArray()[0];
    if (!c) return;
    if (c.role === 'executive' && me.role !== 'executive') throw new Refused(403, 'Only an executive can delete executive messages.');
    this.sql.exec('DELETE FROM chat WHERE id=?', c.id);
    this.act(me, meta, 'chat_delete', 'Deleted a main chat message', `${c.name}: ${c.body}`);
    this.ping();
  }
  do_clearChat(me, b, meta) {
    // Executives clear the whole chat; operators clear everything except executive messages.
    if (me.role === 'executive') this.sql.exec('DELETE FROM chat');
    else this.sql.exec("DELETE FROM chat WHERE role!='executive'");
    this.act(me, meta, 'chat_delete', 'Cleared the main chat', me.role === 'executive' ? 'Every message' : 'Every message except the executive\'s');
    this.ping();
  }
  announcementFor(me, id) {
    const a = this.get('announcement', String(id));
    if (!a || a.clearance > me.user.clearance || !this.may(me, 'announcements')) throw new Refused(404, 'That announcement is not available.');
    return a;
  }
  do_ackAnnouncement(me, b, meta) {
    const a = this.announcementFor(me, b.id), reads = this.get('reads', String(b.id)) || {};
    if (reads[me.uid]) return;
    this.put('reads', String(b.id), { ...reads, [me.uid]: Date.now() });
    this.act(me, meta, 'read', 'Acknowledged an announcement', a.title);
    this.ping();
  }
  kindKey(kind, id) { return kind === 'mission' ? 'm:' + id : String(id); }
  do_askPublisher(me, b, meta) {
    const kind = b.kind === 'mission' ? 'mission' : 'announcement', { post, key } = this.askPost(me, kind, b.id), body = str(b.body, 1000, 'The message');
    if (this.sql.exec('SELECT COUNT(*) n FROM asks WHERE uid=? AND mine=1 AND at>?', me.uid, Date.now() - MIN).one().n >= 10) throw new Refused(429, 'You are sending messages too quickly. Wait a minute.');
    this.sql.exec('INSERT INTO asks(post,uid,mine,exec,body,at,seen) VALUES(?,?,1,0,?,?,0)', key, me.uid, body, Date.now());
    this.act(me, meta, 'ask_question', `Asked about the ${kind} "${post.title}"`, body);
    this.ping();
  }
  do_answerAsk(me, b, meta) {
    const kind = b.kind === 'mission' ? 'mission' : 'announcement', post = this.get(kind, String(b.id)), key = this.kindKey(kind, b.id), u = this.person('personnel', String(b.uid)), body = str(b.body, 1000, 'The message');
    if (!post || (me.role !== 'executive' && post.byId !== me.uid)) throw new Refused(403, 'Only the person who posted this can answer.');
    if (!u || !this.sql.exec('SELECT COUNT(*) n FROM asks WHERE post=? AND uid=?', key, String(b.uid)).one().n) throw new Refused(404, 'That question no longer exists.');
    this.sql.exec('INSERT INTO asks(post,uid,mine,exec,body,at,seen) VALUES(?,?,0,?,?,?,0)', key, String(b.uid), post.byId === me.uid ? 0 : 1, body, Date.now());
    this.act(me, meta, 'ask_answer', `Answered ${u.name} about the ${kind} "${post.title}"`, body);
    this.ping();
  }
  do_seenAsks(me, b) {
    const kind = b.kind === 'mission' ? 'mission' : 'announcement', post = this.get(kind, String(b.id)), key = this.kindKey(kind, b.id), mine = me.role === 'personnel';
    if (!post || me.duress || (!mine && post.byId !== me.uid)) return; // executives reading along do not clear the publisher's unread mark
    const where = mine ? 'post=? AND mine=0 AND seen=0 AND uid=?' : 'post=? AND mine=1 AND seen=0', args = mine ? [key, me.uid] : [key];
    if (!this.sql.exec(`SELECT COUNT(*) n FROM asks WHERE ${where}`, ...args).one().n) return;
    this.sql.exec(`UPDATE asks SET seen=1 WHERE ${where}`, ...args);
    this.ping();
  }
  do_sendMessage(me, b, meta) {
    const body = str(b.body, 2000, 'The message'), thread = me.role + ':' + me.uid;
    if (this.sql.exec('SELECT COUNT(*) n FROM msgs WHERE thread=? AND mine=1 AND at>?', thread, Date.now() - MIN).one().n >= 10) throw new Refused(429, 'You are sending messages too quickly. Wait a minute.');
    this.sql.exec('INSERT INTO msgs(thread,mine,body,at,seen) VALUES(?,1,?,?,0)', thread, body, Date.now());
    this.act(me, meta, 'message', 'Wrote to executives', body);
    this.pushExec(`New message from ${me.name}.`);
    this.ping();
  }
  do_seenMessages(me, b) {
    const exec = me.role === 'executive';
    const thread = exec ? String(b.thread) : me.role + ':' + me.uid, side = exec ? 1 : 0;
    if (!this.sql.exec('SELECT COUNT(*) n FROM msgs WHERE thread=? AND mine=? AND seen=0', thread, side).one().n) return;
    this.sql.exec('UPDATE msgs SET seen=1 WHERE thread=? AND mine=?', thread, side);
    this.ping();
  }

  // ── missions and announcements ──
  owned(me, kind, id) {
    const old = this.get(kind, String(id));
    if (!old) throw new Refused(404, `That ${kind} no longer exists.`);
    if (me.role === 'operator' && old.byId !== me.uid && !(this.power(me, 'editOthers') && old.clearance <= this.power(me, 'reach'))) throw new Refused(403, `You can only change your own ${kind}s.`);
    return old;
  }
  savePost(me, meta, kind, label, b, fields) {
    const old = b.id ? this.owned(me, kind, b.id) : null;
    const id = b.id ? String(b.id) : randomHex(8), now = Date.now(), reach = this.power(me, 'reach');
    if (level(b.clearance) > reach) throw new Refused(403, `Your operator level can only post up to clearance ${reach}.`);
    if (b.disclose === false && (!old || old.disclose) && !this.power(me, 'undisclosed')) throw new Refused(403, 'Your operator level cannot post undisclosed.');
    // Someone else editing a post cannot change whether its author is named.
    const disclose = old && old.byId !== me.uid ? old.disclose : b.disclose !== false;
    this.put(kind, id, { ...old, ...fields, notes: str(b.notes, 3000), contact: str(b.contact, 300), clearance: level(b.clearance), label: LABELS.includes(b.label) ? b.label : LABELS[0], disclose, at: old?.at || now, updated: now, by: old?.by || me.name, byId: old?.byId || me.uid });
    this.act(me, meta, [`${kind}_${old ? 'edit' : 'new'}`, ...(!old && !disclose && me.role === 'operator' ? ['undisclosed'] : [])], `${label} ${old ? 'edited' : 'published'}`, `${fields.title} (${fields.level ? `mission level ${fields.level}, ` : ''}clearance ${b.clearance}${disclose ? '' : ', undisclosed'})`);
    if (!old) this.pushNew(kind, fields.title, level(b.clearance));
    if (kind === 'mission') this.scheduleReminders();
    this.ping();
    return { id };
  }
  deletePost(me, meta, kind, label, id) {
    const old = this.owned(me, kind, id);
    this.del(kind, String(id));
    if (kind === 'mission') { this.del('join', String(id)); this.sql.exec('DELETE FROM mchat WHERE mission=?', String(id)); this.sql.exec('DELETE FROM views WHERE mission=?', String(id)); this.sql.exec('DELETE FROM asks WHERE post=?', 'm:' + id); this.sql.exec('DELETE FROM files WHERE mission=?', String(id)); }
    else { this.del('reads', String(id)); this.sql.exec('DELETE FROM asks WHERE post=?', String(id)); }
    this.act(me, meta, `${kind}_delete`, `${label} deleted`, old.title);
    this.ping();
  }
  hist(who, type, title, clearance, mission) {
    this.sql.exec('INSERT INTO history(who,at,type,title,clearance,mission) VALUES(?,?,?,?,?,?)', who, Date.now(), type, String(title || '').slice(0, 140), Number(clearance) || 0, String(mission || ''));
  }
  do_record(me, b) {
    const role = b.role === 'operator' ? 'operator' : 'personnel', u = this.person(role, String(b.id));
    if (!u) throw new Refused(404, 'That person no longer exists.');
    const reach = me.role === 'executive' ? 5 : this.power(me, 'reach');
    const rows = this.sql.exec('SELECT at,type,title,clearance FROM history WHERE who=? ORDER BY at DESC', role + ':' + String(b.id)).toArray();
    return { name: u.name, role, clearance: u.clearance, level: u.level, entries: rows.map((r) => (r.clearance > reach ? { at: r.at, type: r.type, clearance: r.clearance, redacted: true } : { at: r.at, type: r.type, title: r.title, clearance: r.clearance })) };
  }
  inMission(me, m) {
    if (me.role === 'executive' || me.boss) return 'owner';
    if (me.role === 'operator' && (m.byId === me.uid || (this.power(me, 'editOthers') && m.clearance <= this.power(me, 'reach')))) return 'owner';
    const j = (this.get('join', m.id) || {})[`${me.role}:${me.uid}`];
    return j?.state === 'joined' ? 'member' : null;
  }
  do_seenMission(me, b) {
    if (me.role === 'executive' || me.boss || me.duress) return {};
    const m = this.get('mission', String(b.id));
    if (!m) return {};
    m.id = String(b.id);
    if (m.clearance > (me.role === 'personnel' ? me.user.clearance : this.power(me, 'reach')) && !(me.role === 'operator' && (m.byId === me.uid || m.reqOperators?.includes(me.uid)))) return {};
    if (this.inMission(me, m) === 'owner') return {};
    const now = Date.now(), had = this.sql.exec('SELECT n FROM views WHERE mission=? AND role=? AND uid=?', m.id, me.role, me.uid).toArray()[0];
    if (had) this.sql.exec('UPDATE views SET last=?, n=n+1, name=? WHERE mission=? AND role=? AND uid=?', now, me.name, m.id, me.role, me.uid);
    else { this.sql.exec('INSERT INTO views VALUES(?,?,?,?,?,?,?)', m.id, me.role, me.uid, me.name, now, now, 1); this.ping(STAFF); }
    return {};
  }
  do_missionChat(me, b) {
    const m = this.get('mission', String(b.id));
    if (!m) throw new Refused(404, 'That mission no longer exists.');
    m.id = String(b.id);
    if (me.duress || !this.inMission(me, m)) throw new Refused(403, 'You are not part of this mission.');
    if (['completed', 'cancelled'].includes(m.status)) throw new Refused(423, 'This mission is closed, so its chat is read-only.');
    const body = str(b.body, 1000, 'The message');
    if (this.sql.exec('SELECT COUNT(*) n FROM mchat WHERE mission=? AND role=? AND uid=? AND at>?', m.id, me.role, me.uid, Date.now() - MIN).one().n >= 20) throw new Refused(429, 'You are sending messages too fast. Wait a moment.');
    this.sql.exec('INSERT INTO mchat(mission,role,uid,name,body,at) VALUES(?,?,?,?,?,?)', m.id, me.role, me.uid, me.role === 'executive' || me.boss ? this.execName() : me.name, body, Date.now());
    this.ping();
  }
  do_delMissionChat(me, b) {
    const row = this.sql.exec('SELECT * FROM mchat WHERE id=?', Number(b.msg)).toArray()[0];
    if (!row) throw new Refused(404, 'That message is already gone.');
    const m = this.get('mission', String(row.mission));
    if (m) m.id = String(row.mission);
    const owner = m && this.inMission(me, m) === 'owner', own = row.role === me.role && row.uid === me.uid;
    const amExec = me.role === 'executive' || me.boss;
    if (!own && !(owner && (amExec || row.role !== 'executive'))) throw new Refused(403, 'You cannot delete that message.');
    this.sql.exec('DELETE FROM mchat WHERE id=?', row.id);
    this.ping();
  }
  do_addFile(me, b, meta) {
    this.owned(me, 'mission', b.mission);
    const name = str(b.name, 140, 'The file name'), raw = String(b.data || '').replace(/^data:[^,]*,/, ''), bytes = Math.floor(raw.length * 3 / 4);
    if (!raw) throw new Refused(400, 'That file is empty.');
    if (bytes > 1024 * 1024) throw new Refused(400, 'Files must be 1 MB or smaller.');
    if (this.sql.exec('SELECT COUNT(*) n FROM files WHERE mission=?', String(b.mission)).one().n >= 6) throw new Refused(409, 'A mission can hold up to 6 files.');
    const id = randomHex(8);
    this.sql.exec('INSERT INTO files(id,mission,name,type,size,data,at) VALUES(?,?,?,?,?,?,?)', id, String(b.mission), name, String(b.type || '').slice(0, 80), bytes, raw, Date.now());
    this.act(me, meta, null, 'Added a mission file', `${name} (${bytes / 1024 | 0} KB)`);
    this.ping();
    return { id };
  }
  do_delFile(me, b, meta) {
    const f = this.sql.exec('SELECT id,mission,name FROM files WHERE id=?', String(b.id)).toArray()[0];
    if (!f) return;
    this.owned(me, 'mission', f.mission);
    this.sql.exec('DELETE FROM files WHERE id=?', f.id);
    this.act(me, meta, null, 'Removed a mission file', f.name);
    this.ping();
  }
  do_getFile(me, b) {
    const f = this.sql.exec('SELECT * FROM files WHERE id=?', String(b.id)).toArray()[0];
    if (!f) throw new Refused(404, 'That file no longer exists.');
    const m = this.get('mission', f.mission);
    const ok = !me.duress && !!m && (me.role === 'executive' || (me.role === 'personnel' ? m.clearance <= me.user.clearance : (m.clearance <= this.power(me, 'reach') || m.byId === me.uid || (m.reqOperators || []).includes(me.uid))));
    if (!ok) throw new Refused(403, 'You cannot open that file.');
    return { name: f.name, type: f.type, data: f.data };
  }
  do_saveMission(me, b, meta) {
    const danger = level(b.level), see = level(b.clearance), must = danger >= REQUIRED_FROM;
    if (danger > this.power(me, 'missionMax')) throw new Refused(403, `Your operator level can only post missions up to level ${this.power(me, 'missionMax')}.`);
    const reqLevels = must ? [1, 2, 3, 4, 5].filter((n) => n >= see && Array.isArray(b.reqLevels) && b.reqLevels.includes(n)) : [];
    const reqOperators = must && Array.isArray(b.reqOperators) ? b.reqOperators.map(String).filter((id) => this.get('operator', id)) : [];
    if (must && !reqLevels.length && !reqOperators.length) throw new Refused(400, 'Missions at level 3 and above are required. Choose who must take part, at a clearance that can see it.');
    return this.savePost(me, meta, 'mission', 'Mission', b, {
      level: danger, reqLevels, reqOperators, demote: must ? Math.min(4, Math.max(1, Math.round(Number(b.demote)) || 1)) : 0,
      title: str(b.title, 120, 'The mission name'), details: str(b.details, 8000, 'What they need to know'),
      status: STATUSES.includes(b.status) ? b.status : 'planned', place: str(b.place, 120), when: str(b.when, 120),
      cap: Math.max(0, Math.min(999, Math.round(Number(b.cap)) || 0)), starts: Number(b.starts) > 0 ? Number(b.starts) : 0,
      punish: must ? str(b.punish, 500) : '',
    });
  }
  do_deleteMission(me, b, meta) { this.deletePost(me, meta, 'mission', 'Mission', b.id); }
  do_health(me) {
    let db = false, pushSubs = 0;
    try { db = typeof this.sql.exec('SELECT 1 AS ok').one().ok === 'number' || true; } catch { db = false; }
    try { pushSubs = this.sql.exec('SELECT COUNT(*) AS c FROM push').one().c; } catch { pushSubs = 0; }
    return {
      ok: true, version: VERSION, time: Date.now(),
      db, counts: { personnel: this.list('personnel').length, operators: this.list('operator').length, missions: this.list('mission').length, announcements: this.list('announcement').length },
      email: { service: !!EMAILJS.service_id, privateKey: !!this.env.EMAILJS_PRIVATE_KEY },
      push: { configured: !!this.env.VAPID_PRIVATE_KEY, subscribers: pushSubs },
      execCode: { custom: !!this.get('config', 'execHash'), builtIn: !!this.env.EXEC_CODE },
    };
  }
  do_clearPastMissions(me, b, meta, aux) {
    this.guardExec(aux);
    const gone = this.list('mission').filter((m) => ['completed', 'cancelled'].includes(m.status));
    for (const m of gone) { this.del('mission', m.id); this.del('join', m.id); this.sql.exec('DELETE FROM mchat WHERE mission=?', m.id); this.sql.exec('DELETE FROM views WHERE mission=?', m.id); this.sql.exec('DELETE FROM asks WHERE post=?', 'm:' + m.id); this.sql.exec('DELETE FROM files WHERE mission=?', m.id); }
    this.act(me, meta, 'mission_delete', 'Past missions cleared', `${gone.length} removed`);
    this.ping();
    return { removed: gone.length };
  }
  do_saveAnnouncement(me, b, meta) {
    if (b.pinned && !this.power(me, 'pin') && !(b.id && this.get('announcement', String(b.id))?.pinned)) throw new Refused(403, 'Your operator level cannot pin announcements.');
    return this.savePost(me, meta, 'announcement', 'Announcement', b, { title: str(b.title, 120, 'The title'), body: str(b.body, 4000, 'The announcement'), pinned: !!b.pinned });
  }
  do_deleteAnnouncement(me, b, meta) { this.deletePost(me, meta, 'announcement', 'Announcement', b.id); }

  // ── people ──
  codeTaken(h, except) { return [...this.list('personnel'), ...this.list('operator')].some((u) => (u.hash === h || u.duress === h) && u.id !== except); }
  saveAccount(me, meta, role, b, { codeHash, duressHash, builtIn }, fields) {
    const old = b.id ? this.get(role, String(b.id)) : null; // the code is kept so executives can look it up; nobody else is ever sent it
    if (b.id && !old) throw new Refused(404, 'That account no longer exists.');
    if (!old && !codeHash) throw new Refused(400, 'The access code is empty.');
    if ((codeHash || duressHash || b.noDuress) && !this.power(me, 'addCodes')) throw new Refused(403, 'Your operator level cannot add or change access codes.');
    const reach = this.power(me, 'reach'), grant = this.power(me, 'grant');
    if (role === 'personnel' && old?.clearance > reach) throw new Refused(403, `Your operator level can only manage personnel up to clearance ${reach}.`);
    if (role === 'personnel' && fields.clearance > grant) throw new Refused(403, `Your operator level can only grant clearance up to ${grant}.`);
    if (role === 'personnel' && !this.power(me, 'setClearance') && fields.clearance !== (old?.clearance || 1)) throw new Refused(403, old ? 'Your operator level cannot change clearance.' : 'Your operator level can only add people at clearance 1.');
    if (!!b.disabled !== !!old?.disabled && !this.power(me, 'disable')) throw new Refused(403, 'Your operator level cannot disable or restore access.');
    // Only executives can switch the device check off.
    const bind = me.role === 'executive' ? b.bind !== false : old?.bind ?? true;
    const id = b.id ? String(b.id) : randomHex(8), name = str(b.name, 60, 'The nickname');
    const rankOf = role === 'operator' ? 'level' : 'clearance';
    // Only executives hand out custom levels. If someone else moves a person to another level, the custom one ends.
    let custom = old?.custom && old[rankOf] === fields[rankOf] ? old.custom : null;
    if (me.role === 'executive' && b.custom !== undefined) custom = b.custom ? String(b.custom) : null;
    const chosen = custom && this.get('level', custom);
    if (custom && chosen?.role !== role) throw new Refused(404, 'That custom level no longer exists.');
    if (chosen) fields[rankOf] = chosen.rank;
    const finalCode = codeHash || old.hash, finalDuress = duressHash || (b.noDuress ? null : old?.duress || null);
    if (finalCode === finalDuress) throw new Refused(400, 'The duress code must be different from the normal code.');
    for (const h of [codeHash, duressHash]) {
      if (h && (this.codeTaken(h, id) || h === builtIn || h === this.get('config', 'execHash'))) throw new Refused(409, 'That code cannot be used. Choose a different one.');
    }
    const allowVpn = me.role === 'executive' ? !!b.allowVpn : !!old?.allowVpn;
    const next = { ...old, name, ...fields, allowVpn, custom: custom || undefined, bind, devices: old?.devices || [], disabled: !!b.disabled, hash: finalCode, code: codeHash ? String(b.code).trim() : old?.code, duress: finalDuress, at: old?.at || Date.now() };
    if (!next.bind && !next.locked?.duress) delete next.locked;
    this.put(role, id, next);
    if (old && (codeHash || next.disabled)) this.endSessions(role, id);
    if (old && (role === 'personnel' ? old.clearance !== next.clearance : old.level !== next.level)) this.hist(role + ':' + id, 'clearance', 'Set to level ' + (role === 'personnel' ? next.clearance : next.level), role === 'personnel' ? next.clearance : next.level, '');
    const notes = [chosen && old?.custom !== custom ? `custom level ${chosen.name}` : '', role === 'personnel' && old?.clearance !== next.clearance ? `clearance level ${next.clearance}` : '', role === 'operator' && old?.level !== next.level ? `operator level ${next.level}` : '', role === 'operator' && (old?.extra || []).join() !== (next.extra || []).join() ? `extra permissions: ${next.extra.join(', ') || 'none'}` : '', old && codeHash ? 'new code' : '', duressHash ? 'duress code set' : b.noDuress && old?.duress ? 'duress code removed' : '', old && old.disabled !== next.disabled ? (next.disabled ? 'access disabled' : 'access restored') : '', old && old.bind !== next.bind ? `device check ${next.bind ? 'on' : 'off'}` : ''].filter(Boolean);
    const moved = old && (old.custom !== next.custom || old.clearance !== next.clearance || old.level !== next.level);
    this.act(me, meta, [`${role}_${old ? 'edit' : 'add'}`, moved && 'level_change', old && codeHash && 'code_change', old && !old.disabled && next.disabled && 'access_off', old?.disabled && !next.disabled && 'access_on'].filter(Boolean), `${role === 'operator' ? 'Operator' : 'Personnel'} ${old ? 'updated' : 'added'}`, name + (notes.length ? ` (${notes.join(', ')})` : ''));
    this.ping();
    return { id };
  }
  deleteAccount(me, meta, role, id) {
    const old = this.get(role, String(id));
    if (!old) return;
    this.del(role, String(id));
    this.endSessions(role, String(id));
    this.act(me, meta, `${role}_remove`, `${role === 'operator' ? 'Operator' : 'Personnel'} removed`, old.name);
    this.ping();
  }
  do_savePersonnel(me, b, meta, h) { return this.saveAccount(me, meta, 'personnel', b, h, { clearance: level(b.clearance) }); }
  do_deletePersonnel(me, b, meta) { this.deleteAccount(me, meta, 'personnel', b.id); }
  do_saveOperator(me, b, meta, h) { 
    const extra = (Array.isArray(b.extra) ? b.extra : []).filter((p) => Object.hasOwn(POWERS, p) && !NUMERIC.includes(p));
    return this.saveAccount(me, meta, 'operator', b, h, { level: level(b.level), extra }); }
  do_deleteOperator(me, b, meta) { this.deleteAccount(me, meta, 'operator', b.id); }
  account(me, b) {
    const role = b.role === 'operator' ? 'operator' : 'personnel';
    if (role === 'operator' && me.role !== 'executive') throw new Refused(403, 'Only executives can manage operators.');
    const u = this.get(role, String(b.id));
    if (!u) throw new Refused(404, 'That account no longer exists.');
    return { role, id: String(b.id), u };
  }
  do_decideDevice(me, b, meta) {
    const { role, id, u } = this.account(me, b);
    const d = u.devices.find((x) => x.key === b.key && !x.ok);
    if (!d) throw new Refused(404, 'That device is no longer waiting.');
    // Approving binds this one device and drops any others that were waiting.
    u.devices = b.approve ? [{ ...d, ok: true }] : u.devices.filter((x) => x !== d);
    // It can also settle the nickname and clearance in the same step.
    if (b.approve && role === 'personnel' && b.clearance !== undefined && level(b.clearance) !== u.clearance) { u.clearance = level(b.clearance); delete u.custom; }
    if (b.approve && b.name !== undefined) u.name = str(b.name, 60, 'The nickname');
    this.put(role, id, u);
    this.act(me, meta, b.approve ? 'device_approved' : 'device_refused', b.approve ? 'Device approved' : 'Device refused', `${u.name}, ${d.name}, ${d.ip}${b.approve && role === 'personnel' ? ` (clearance level ${u.clearance})` : ''}`);
    this.ping();
  }
  do_unlock(me, b, meta) {
    const { role, id, u } = this.account(me, b);
    const { locked, ...rest } = u;
    this.put(role, id, { ...rest, devices: b.newDevice ? [] : u.devices });
    this.endSessions(role, id);
    this.act(me, meta, 'code_unlocked', 'Code unlocked', `${u.name}, ${b.newDevice ? 'next device needs approval' : 'same device as before'}`);
    this.ping();
  }
  do_lockCode(me, b, meta) {
    const { role, id, u } = this.account(me, b);
    const mins = Number(b.minutes) > 0 ? Math.min(Math.floor(Number(b.minutes)), 60 * 24 * 30) : 0;
    u.locked = { at: Date.now(), by: 'exec', until: mins ? Date.now() + mins * MIN : null };
    this.put(role, id, u);
    this.endSessions(role, id);
    this.act(me, meta, null, 'Locked a code', `${u.name}${mins ? ` for ${mins} min` : ' until unlocked'}`);
    this.ping();
  }
  do_resetDevices(me, b, meta) {
    const { role, id, u } = this.account(me, b);
    this.put(role, id, { ...u, devices: [] });
    this.endSessions(role, id);
    this.act(me, meta, 'device_removed', 'Device removed', `${u.name}, next device needs approval`);
    this.ping();
  }
  cleanRow(p, v) { return p === 'idle' ? idleOf(v) : NUMERIC.includes(p) ? level(v) : v ? 1 : 0; }
  do_saveLevel(me, b, meta) {
    const old = b.id ? this.get('level', String(b.id)) : null;
    if (b.id && !old) throw new Refused(404, 'That level no longer exists.');
    const role = old ? old.role : b.role === 'operator' ? 'operator' : 'personnel', base = role === 'operator' ? this.powers() : this.perms(), rank = level(b.rank ?? old?.rank);
    const name = str(b.name ?? old?.name, 30, 'The level name'), id = old ? String(b.id) : randomHex(5);
    if (this.list('level').some((l) => l.id !== id && l.role === role && l.name.toLowerCase() === name.toLowerCase())) throw new Refused(409, 'There is already a level with that name.');
    if (!old && this.list('level').length >= 40) throw new Refused(400, 'You can have 40 custom levels at most.');
    // A new level starts as a copy of the normal level with the same rank.
    const rows = Object.fromEntries(Object.keys(base).map((p) => [p, b.rows && p in b.rows ? this.cleanRow(p, b.rows[p]) : old?.rows[p] ?? base[p][rank - 1]]));
    this.put('level', id, { name, role, rank, rows, at: old?.at || Date.now() });
    if (old && old.rank !== rank) for (const { id: uid, ...u } of this.list(role)) if (u.custom === id) this.put(role, uid, { ...u, [role === 'operator' ? 'level' : 'clearance']: rank });
    this.act(me, meta, 'perms', `Custom level ${old ? 'changed' : 'added'}`, `${name} (${role}, ranks as level ${rank})`);
    this.ping();
    return { id };
  }
  do_deleteLevel(me, b, meta) {
    const old = this.get('level', String(b.id));
    if (!old) return;
    this.del('level', String(b.id));
    for (const { id, custom, ...u } of this.list(old.role)) if (custom === String(b.id)) this.put(old.role, id, u);
    this.act(me, meta, 'perms', 'Custom level removed', old.name);
    this.ping();
  }
  do_setPerms(me, b, meta) {
    const op = b.table === 'powers', base = op ? POWERS : PERMS, before = op ? this.powers() : this.perms(), next = {}, changes = [];
    for (const p of Object.keys(base)) {
      const row = b.rows?.[p];
      if (!Array.isArray(row) || row.length !== 5) throw new Refused(400, 'The permissions could not be read.');
      next[p] = row.map((v) => this.cleanRow(p, v));
      next[p].forEach((v, i) => { if (v !== before[p][i]) changes.push(`level ${i + 1} ${p} ${NUMERIC.includes(p) ? v : v ? 'on' : 'off'}`); });
    }
    this.put('config', op ? 'powers' : 'perms', next);
    if (changes.length) this.act(me, meta, 'perms', `${op ? 'Operator' : 'Clearance'} permissions changed`, changes.join(', '));
    this.ping();
  }

  // ── broadcasts: shown in front of everything until acknowledged ──
  do_sendPopup(me, b, meta) {
    const to = ['all', 'personnel', 'operator', 'some'].includes(b.to) ? b.to : 'all';
    const people = to === 'some' ? (Array.isArray(b.people) ? b.people.map(String) : []).filter((k) => { const [role, id] = k.split(':'); return MEMBERS.includes(role) && this.get(role, id || ''); }) : [];
    if (to === 'some' && !people.length) throw new Refused(400, 'Choose at least one person.');
    const title = str(b.title, 120, 'The title'), id = randomHex(8);
    this.put('popup', id, { title, body: str(b.body, 2000, 'The message'), emergency: !!b.emergency, to, people, at: Date.now() });
    this.act(me, meta, 'popup_sent', b.emergency ? 'Emergency broadcast sent' : 'Pop-up message sent', `${title} (to ${to === 'some' ? people.map((k) => this.get(...k.split(':')).name).join(', ') : { all: 'everyone', personnel: 'all personnel', operator: 'all operators' }[to]})`);
    this.ping();
    return { id };
  }
  do_deletePopup(me, b, meta) {
    const old = this.get('popup', String(b.id));
    if (!old) return;
    this.del('popup', String(b.id)); this.del('reads', String(b.id));
    this.act(me, meta, null, 'Pop-up message removed', old.title);
    this.ping();
  }
  do_ackPopup(me, b, meta) {
    const p = this.get('popup', String(b.id)), reads = this.get('reads', String(b.id)) || {}, key = `${me.role}:${me.uid}`;
    if (!p || reads[key] || !this.popupFor(p, me.role, me.user, me.uid)) return;
    this.put('reads', String(b.id), { ...reads, [key]: Date.now() });
    this.act(me, meta, 'popup_read', 'Acknowledged a pop-up message', p.title);
    this.ping();
  }

  // ── system ──
  setTimed(me, b, meta, key, label) {
    const mins = Number(b.minutes) || 0;
    if (mins < 0 || mins > 43200) throw new Refused(400, 'Choose a duration of 30 days or less.');
    const v = { on: !!b.on, reason: str(b.reason, 300), until: b.on && mins ? Date.now() + mins * MIN : null, at: Date.now() };
    this.put('config', key, v);
    this.act(me, meta, `${key}_${v.on ? 'start' : 'end'}`, `${label} ${v.on ? 'started' : 'ended'}`, v.on ? [v.reason, mins ? `${mins} min` : 'until ended'].filter(Boolean).join(', ') : '');
    this.ping();
  }
  do_setLockdown(me, b, meta, aux) { this.guardExec(aux); this.setTimed(me, b, meta, 'lockdown', 'Lockdown'); }
  do_setMaintenance(me, b, meta) { this.setTimed(me, b, meta, 'maintenance', 'Maintenance'); }
  do_replyMessage(me, b, meta) {
    const [role, id] = String(b.thread).split(':');
    if (!['personnel', 'operator'].includes(role) || !this.person(role, id)) throw new Refused(404, 'That account no longer exists.');
    const body = str(b.body, 2000, 'The message');
    this.sql.exec('INSERT INTO msgs(thread,mine,body,at,seen) VALUES(?,0,?,?,0)', role + ':' + id, body, Date.now());
    this.act(me, meta, null, `Replied to ${this.person(role, id).name}`, body);
    this.ping();
  }
  do_setExecCode(me, b, meta, { codeHash }) {
    if (!codeHash) throw new Refused(400, 'The access code is empty.');
    if (this.codeTaken(codeHash)) throw new Refused(409, 'That code cannot be used. Choose a different one.');
    this.put('config', 'execHash', codeHash);
    this.sql.exec("DELETE FROM sessions WHERE uid='executive' AND sid<>?", me.sid);
    this.act(me, meta, 'exec_code', 'Executive code changed', 'Other executive sessions were signed out');
    this.ping();
  }
  do_setExecName(me, b, meta) { this.put('config', 'execName', str(b.name, 60, 'The name')); this.act(me, meta, 'exec_code', 'Executive chat name changed', str(b.name, 60)); this.ping(); }
  do_setVpnBlock(me, b, meta) {
    const v = { personnel: b.personnel ? 1 : 0, operator: b.operator ? 1 : 0 };
    this.put('config', 'vpn', v);
    this.act(me, meta, 'exec_code', 'VPN blocking changed', `personnel ${v.personnel ? 'on' : 'off'}, operators ${v.operator ? 'on' : 'off'}`);
    this.ping(EXEC);
  }
  // A backup holds everything except who is signed in right now.
  do_backup(me, b, meta) {
    this.act(me, meta, 'backup', 'Backup downloaded');
    const all = (q) => this.sql.exec(q).raw().toArray();
    return { format: 'sc-intelligence-backup', version: VERSION, at: Date.now(), tables: Object.fromEntries(Object.entries(TABLES).map(([t, cols]) => [t, all(`SELECT ${cols.join(',')} FROM ${t}`)])) };
  }
  do_restore(me, b, meta) {
    const d = b.data, bad = () => { throw new Refused(400, 'That file is not a complete SC Intelligence backup. Nothing was changed.'); };
    if (d?.format !== 'sc-intelligence-backup' || !d.tables) bad();
    for (const [t, cols] of Object.entries(TABLES)) if (!Array.isArray(d.tables[t]) || d.tables[t].some((row) => !Array.isArray(row) || row.length !== cols.length || row.some((v) => v !== null && typeof v !== 'string' && typeof v !== 'number'))) bad();
    try { for (const row of d.tables.docs) JSON.parse(row[2]); for (const row of d.tables.events) JSON.parse(row[3]); } catch { bad(); }
    const pepper = d.tables.docs.find((row) => row[0] === 'config' && row[1] === 'pepper');
    if (!pepper || !/^"[0-9a-f]{64}"$/.test(pepper[2])) bad();
    this.ctx.storage.transactionSync(() => {
      for (const [t, cols] of Object.entries(TABLES)) {
        this.sql.exec(`DELETE FROM ${t}`);
        for (const row of d.tables[t]) this.sql.exec(`INSERT INTO ${t}(${cols.join(',')}) VALUES(${cols.map(() => '?').join(',')})`, ...row);
      }
      this.sql.exec('DELETE FROM sessions'); this.sql.exec('DELETE FROM fails');
    });
    this.key = null; // codes are checked with the key that came with the backup
    this.act(me, meta, 'backup', 'Backup restored', `Made ${new Date(Number(d.at) || 0).toUTCString()}`);
    this.ping();
  }
  do_setExecIdle(me, b, meta) { this.put('config', 'execIdle', idleOf(b.minutes)); this.act(me, meta, 'exec_code', 'Executive auto sign-out changed', Number(b.minutes) ? `${b.minutes} min` : 'never'); this.ping(EXEC); }
  do_banIp(me, b, meta) {
    const ip = str(b.ip, 60, 'The IP address');
    if (!/^\d{1,3}(\.\d{1,3}){3}$|^(?=.*:)[0-9a-f:]{3,45}$/i.test(ip)) throw new Refused(400, 'That is not a valid IP address.');
    if (ipKey(ip) === ipKey(meta.ip)) throw new Refused(400, 'That is the network you are using right now.');
    this.put('ban', ipKey(ip), { ip, at: Date.now() });
    this.act(me, meta, 'network_block', 'Network blocked', ip);
    this.ping();
  }
  do_unbanIp(me, b, meta) { this.del('ban', String(b.id)); this.act(me, meta, 'network_unblock', 'Network unblocked', String(b.id).slice(0, 60)); this.ping(); }
  do_endSession(me, b, meta) {
    const s = this.sql.exec('SELECT * FROM sessions WHERE sid=?', String(b.sid)).toArray()[0];
    if (!s) return;
    this.sql.exec('DELETE FROM sessions WHERE sid=?', s.sid);
    this.act(me, meta, 'session_end', 'Session ended', this.person(s.role, s.uid)?.name || 'Executive');
    this.ping();
  }
  do_saveAlert(me, b, meta) {
    const email = str(b.email, 200, 'The email address');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Refused(400, 'That is not a valid email address.');
    const actions = (Array.isArray(b.actions) ? b.actions : []).filter((a) => Object.hasOwn(ALERTS, a));
    if (!actions.length) throw new Refused(400, 'Choose at least one action to be emailed about.');
    const people = (Array.isArray(b.people) ? b.people : []).filter((p) => { const [r, id] = String(p).split(':'); return STAFF.concat('personnel').includes(r) && r !== 'executive' && this.get(r, id || ''); });
    if (b.only && !people.length) throw new Refused(400, 'Choose at least one person, or switch to everyone.');
    const old = b.id ? this.get('alert', String(b.id)) : null, id = old ? String(b.id) : randomHex(8);
    if (!old && this.list('alert').length >= 20) throw new Refused(400, 'You can have 20 email alerts at most.');
    this.put('alert', id, { ...old, email, actions, people, paused: !!b.paused, at: old?.at || Date.now() });
    this.act(me, meta, 'alerts_changed', `Email alert ${old ? 'updated' : 'added'}`, email);
    this.ping(EXEC);
    return { id };
  }
  do_deleteAlert(me, b, meta) {
    const old = this.get('alert', String(b.id));
    if (!old) return;
    this.del('alert', String(b.id));
    this.act(me, meta, 'alerts_changed', 'Email alert deleted', old.email);
    this.ping(EXEC);
  }
  async do_testAlert(me, b) {
    const rule = this.get('alert', String(b.id));
    if (!rule) throw new Refused(404, 'That email alert no longer exists.');
    return { result: await this.email({ ...rule, id: String(b.id) }, 'SC Intelligence: test email', 'This is a test. If you can read it, your email alerts work.') };
  }
}
