"use strict";
// Public legal pages that Meta requires for the Instagram app (privacy policy, data deletion).
// Plain static HTML with no user input, so nothing here needs escaping.
Object.defineProperty(exports, "__esModule", { value: true });
exports.DATA_DELETION_HTML = exports.PRIVACY_HTML = void 0;
const COMPANY = 'ООО «UzAuto TRAILER»';
const ADDRESS = 'Toshkent, Mirzo Ulug‘bek ko‘chasi, 30';
const EMAIL = 'info@trailer.uz';
const PHONE = '+998 71 202 32 23';
const UPDATED = '2026-12-13';
function page(title, body) {
    return `<!DOCTYPE html>
<html lang="uz">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} — UzAuto TRAILER CRM</title>
<style>
  body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; max-width: 760px; margin: 0 auto; padding: 32px 20px 64px; color: #1f2a2e; line-height: 1.6; }
  h1 { font-size: 1.6rem; margin-bottom: 4px; }
  h2 { font-size: 1.2rem; margin-top: 40px; padding-top: 24px; border-top: 1px solid #dde3e5; }
  h3 { font-size: 1rem; margin-bottom: 4px; }
  nav a { margin-right: 14px; }
  .muted { color: #5b6a70; font-size: 0.9rem; }
  a { color: #0f6e74; }
</style>
</head>
<body>
<h1>${title}</h1>
<p class="muted">UzAuto TRAILER CRM · ${UPDATED}</p>
<nav><a href="#uz">O‘zbekcha</a><a href="#ru">Русский</a><a href="#en">English</a></nav>
${body}
</body>
</html>`;
}
const contact = `${COMPANY}, ${ADDRESS}. Email: <a href="mailto:${EMAIL}">${EMAIL}</a>, tel: ${PHONE}`;
exports.PRIVACY_HTML = page('Maxfiylik siyosati / Политика конфиденциальности / Privacy Policy', `
<h2 id="uz">O‘zbekcha</h2>
<p>UzAuto TRAILER CRM — ${COMPANY} sotuv bo‘limining ichki tizimi. U mijozlar murojaatlarini (lead) qabul qilish va kompaniyaning Instagram akkauntiga kelgan Direct xabarlarga javob berish uchun ishlatiladi.</p>
<h3>Qanday ma’lumotlar yig‘iladi</h3>
<p>Instagram orqali kompaniyaga yozgan foydalanuvchining Instagram ID raqami, foydalanuvchi nomi, xabar matni va yuborilgan vaqti. Mijoz o‘zi bergan ism, telefon raqami va qiziqqan mahsulot.</p>
<h3>Nima uchun ishlatiladi</h3>
<p>Faqat mijoz murojaatiga javob berish, savdo jarayonini yuritish va xizmat sifatini nazorat qilish uchun. Ma’lumotlar sotilmaydi, reklama uchun uchinchi shaxslarga berilmaydi.</p>
<h3>Saqlash va himoya</h3>
<p>Ma’lumotlar kompaniya serverida saqlanadi, ularga faqat vakolatli xodimlar kiradi. Instagram kirish tokeni shifrlangan holda saqlanadi. Ma’lumotlar xizmat ko‘rsatish uchun kerak bo‘lgan muddat davomida saqlanadi.</p>
<h3>Huquqlaringiz</h3>
<p>Siz o‘zingiz haqingizdagi ma’lumotni ko‘rish, tuzatish yoki o‘chirishni so‘rashingiz mumkin. Batafsil: <a href="data-deletion">ma’lumotlarni o‘chirish</a>.</p>
<h3>Aloqa</h3>
<p>${contact}</p>

<h2 id="ru">Русский</h2>
<p>UzAuto TRAILER CRM — внутренняя система отдела продаж ${COMPANY}. Она используется для приёма заявок клиентов и ответов на сообщения Direct, поступающие в Instagram-аккаунт компании.</p>
<h3>Какие данные собираются</h3>
<p>Instagram ID, имя пользователя, текст и время сообщений пользователей, написавших компании в Instagram. Имя, номер телефона и интересующий товар, которые клиент сообщил сам.</p>
<h3>Как используются данные</h3>
<p>Только для ответа на обращения клиентов, ведения продаж и контроля качества обслуживания. Данные не продаются и не передаются третьим лицам для рекламы.</p>
<h3>Хранение и защита</h3>
<p>Данные хранятся на сервере компании, доступ к ним есть только у уполномоченных сотрудников. Токен доступа Instagram хранится в зашифрованном виде. Данные хранятся столько, сколько нужно для обслуживания клиента.</p>
<h3>Ваши права</h3>
<p>Вы можете запросить просмотр, исправление или удаление своих данных. Подробнее: <a href="data-deletion">удаление данных</a>.</p>
<h3>Контакты</h3>
<p>${contact}</p>

<h2 id="en">English</h2>
<p>UzAuto TRAILER CRM is the internal sales system of ${COMPANY}. It is used to receive customer enquiries and to reply to Direct messages sent to the company's Instagram account.</p>
<h3>What we collect</h3>
<p>For people who message the company on Instagram: their Instagram-scoped ID, username, and the text and time of their messages. The name, phone number and product of interest that a customer gives us.</p>
<h3>How we use it</h3>
<p>Only to answer customer enquiries, run the sales process and check service quality. We do not sell the data or share it with third parties for advertising.</p>
<h3>Storage and security</h3>
<p>Data is stored on the company's server and only authorised staff can access it. The Instagram access token is stored encrypted. Data is kept for as long as it is needed to serve the customer.</p>
<h3>Your rights</h3>
<p>You can ask to see, correct or delete the data we hold about you. See <a href="data-deletion">data deletion</a>.</p>
<h3>Contact</h3>
<p>${contact}</p>
`);
exports.DATA_DELETION_HTML = page('Ma’lumotlarni o‘chirish / Удаление данных / Data Deletion', `
<h2 id="uz">O‘zbekcha</h2>
<p>UzAuto TRAILER CRM saqlagan Instagram xabarlaringiz va boshqa ma’lumotlaringizni o‘chirish uchun:</p>
<ol>
<li><a href="mailto:${EMAIL}?subject=Data%20deletion">${EMAIL}</a> manziliga “Ma’lumotlarni o‘chirish” mavzusida xat yozing yoki kompaniya Instagram akkauntiga Direct orqali shu so‘rovni yuboring.</li>
<li>Instagram foydalanuvchi nomingizni yoki telefon raqamingizni ko‘rsating.</li>
<li>Ma’lumotlaringiz 30 kun ichida o‘chiriladi va sizga javob yuboriladi.</li>
</ol>
<p>Ilovaning Instagram akkauntingizga kirishini Instagram’da ham bekor qilishingiz mumkin: Sozlamalar → Veb-sayt ruxsatlari → Ilovalar va veb-saytlar.</p>

<h2 id="ru">Русский</h2>
<p>Чтобы удалить ваши сообщения Instagram и другие данные, сохранённые в UzAuto TRAILER CRM:</p>
<ol>
<li>Напишите на <a href="mailto:${EMAIL}?subject=Data%20deletion">${EMAIL}</a> с темой «Удаление данных» или отправьте этот запрос в Direct Instagram-аккаунта компании.</li>
<li>Укажите ваше имя пользователя Instagram или номер телефона.</li>
<li>Данные будут удалены в течение 30 дней, и мы сообщим вам об этом.</li>
</ol>
<p>Вы также можете отозвать доступ приложения в Instagram: Настройки → Разрешения для сайтов → Приложения и сайты.</p>

<h2 id="en">English</h2>
<p>To delete your Instagram messages and other data stored in UzAuto TRAILER CRM:</p>
<ol>
<li>Email <a href="mailto:${EMAIL}?subject=Data%20deletion">${EMAIL}</a> with the subject “Data deletion”, or send the request by Direct message to the company's Instagram account.</li>
<li>Include your Instagram username or phone number.</li>
<li>We delete your data within 30 days and confirm by reply.</li>
</ol>
<p>You can also remove the app's access in Instagram: Settings → Website permissions → Apps and websites.</p>
<p class="muted">${contact}</p>
`);
