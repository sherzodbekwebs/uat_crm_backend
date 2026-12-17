import { test } from 'node:test';
import assert from 'node:assert/strict';
import { newDb, DataType } from 'pg-mem';
import { readFileSync } from 'node:fs';
import { hash } from 'bcryptjs';
import pg from 'pg';
test('Authenticated lead lifecycle, validation, conflict and history', async () => {
    process.env.NODE_ENV = 'test';
    process.env.JWT_SECRET = 'test-only-secret-value-with-more-than-32-characters';
    process.env.INSTAGRAM_TRACE_FILE = require('node:path').join(require('node:os').tmpdir(), 'ig-trace-' + process.pid + '.log');
    process.env.DATABASE_URL = 'postgresql://test:test@localhost/test'; process.env.PORT = '0';
    const db = newDb(); db.public.registerFunction({name:'pg_advisory_xact_lock',args:[DataType.integer],returns:DataType.integer,implementation:()=>1}); db.public.registerFunction({name:'nullif',args:[DataType.text,DataType.text],returns:DataType.text,implementation:(a:string,b:string)=>a===b?null:a}); db.public.registerFunction({name:'greatest',args:[DataType.timestamptz,DataType.timestamptz],returns:DataType.timestamptz,implementation:(a:any,b:any)=>a==null?b:b==null?a:(new Date(a)>=new Date(b)?a:b)}); db.public.none(readFileSync('sql/001-init.sql', 'utf8'));
    const adapter = db.adapters.createPg(); (pg as any).Pool = adapter.Pool;
    const { pool } = require('./database');
    await pool.query('INSERT INTO users(username,name,role,password_hash) VALUES($1,$2,$3,$4)', ['admin', 'Admin', 'admin', await hash('test-password', 4)]);
    const { start } = require('./main'); const app = await start(); const address = app.getHttpServer().address(); const base = `http://127.0.0.1:${address.port}/api`;
    let token = '';
    async function req(path: string, method = 'GET', body?: unknown) { const r = await fetch(base + path, { method, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) }, body: body ? JSON.stringify(body) : undefined }); return { status: r.status, data: await r.json() }; }
    const payloadOf = (l: any) => { const { id, createdAt, updatedAt, ...rest } = l; return rest; };
    try {
        assert.equal((await req('/leads')).status, 401);
        assert.equal((await req('/auth/login', 'POST', { username: 'admin', password: 'bad' })).status, 401);
        const auth = await req('/auth/login', 'POST', { username: 'admin', password: 'test-password' }); assert.equal(auth.status, 201); token = auth.data.token;
        const adminToken = token;
        for (const legalPath of ['/privacy', '/data-deletion']) {
            const page = await fetch(base + legalPath);
            assert.equal(page.status, 200); assert.match(page.headers.get('content-type') || '', /text\/html/);
            assert.match(await page.text(), /info@trailer\.uz/);
        }
        async function callbackReason(query: string) { const r = await fetch(base + '/instagram/callback?' + query, { redirect: 'manual' }); assert.equal(r.status, 302); return new URL(r.headers.get('location') || '').searchParams; }
        const denied = await callbackReason('error=access_denied&error_reason=user_denied&error_description=Permissions+error');
        assert.equal(denied.get('instagram'), 'error'); assert.equal(denied.get('reason'), 'denied'); assert.equal(denied.get('detail'), 'Permissions error');
        assert.equal((await callbackReason('state=x')).get('reason'), 'missing_code');
        assert.equal((await callbackReason('code=x&state=x')).get('reason'), 'config');
        Object.assign(process.env, { INSTAGRAM_APP_ID: '123', INSTAGRAM_APP_SECRET: 'test-secret', INSTAGRAM_REDIRECT_URI: 'https://crm.test/api/instagram/callback', INSTAGRAM_WEBHOOK_VERIFY_TOKEN: 'verify', INSTAGRAM_TOKEN_ENCRYPTION_KEY: 'a'.repeat(64), INSTAGRAM_LOGIN_MODE: 'instagram' });
        assert.equal((await req('/instagram/status')).data.setupReady, true);
        const igUrl = new URL((await req('/instagram/connect')).data.url);
        assert.equal(igUrl.origin + igUrl.pathname, 'https://www.instagram.com/oauth/authorize');
        assert.equal(igUrl.searchParams.get('scope'), 'instagram_business_basic,instagram_business_manage_messages,instagram_business_manage_comments');
        assert.equal(igUrl.searchParams.get('config_id'), null);
        // Full Instagram Login callback against stubbed Meta endpoints.
        const realFetch = globalThis.fetch; const metaCalls: string[] = [];
        globalThis.fetch = (async (input: any, init?: any) => {
            const url = String(input);
            if (!/^https:\/\/(api|graph)\.instagram\.com\//.test(url)) return realFetch(input, init);
            metaCalls.push(url.split('?')[0]);
            const body = url.startsWith('https://api.instagram.com/oauth/access_token') ? { access_token: 'short-token', user_id: 777 }
                : url.startsWith('https://graph.instagram.com/access_token') ? { access_token: 'long-token', expires_in: 5184000 }
                : url.includes('/me') ? { user_id: '777', username: 'uzautotrailer_official' }
                : { success: true };
            return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }) as typeof fetch;
        try {
            const done = await callbackReason('code=abc&state=' + encodeURIComponent(igUrl.searchParams.get('state') || ''));
            assert.equal(done.get('instagram'), 'connected', 'reason=' + done.get('reason') + ' detail=' + done.get('detail'));
            assert.ok(metaCalls.some(u => u.endsWith('/subscribed_apps')));
        } finally { globalThis.fetch = realFetch; }
        const igStatus = (await req('/instagram/status')).data;
        assert.equal(igStatus.connected, true); assert.equal(igStatus.username, 'uzautotrailer_official'); assert.equal(igStatus.webhookSubscribed, true);
        // Signed webhook: a customer message is saved; a bad signature is rejected; both show in the trace.
        const { createHmac } = await import('node:crypto');
        const hook = JSON.stringify({ object: 'instagram', entry: [{ id: '777', time: Date.now(), messaging: [{ sender: { id: '555' }, recipient: { id: '777' }, timestamp: Date.now(), message: { mid: 'm-test-1', text: 'Salom' } }] }] });
        const postHook = (secret: string) => fetch(base + '/instagram/webhook', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Hub-Signature-256': 'sha256=' + createHmac('sha256', secret).update(hook).digest('hex') }, body: hook });
        assert.equal((await postHook('test-secret')).status, 200);
        assert.equal((await postHook('wrong-secret')).status, 401);
        process.env.INSTAGRAM_WEBHOOK_SECRETS = 'meta-app-secret';
        assert.equal((await postHook('meta-app-secret')).status, 200);
        delete process.env.INSTAGRAM_WEBHOOK_SECRETS;
        assert.equal((await fetch(base + '/instagram/webhook-trace?token=nope')).status, 403);
        const trace = await (await fetch(base + '/instagram/webhook-trace?token=verify')).json();
        assert.deepEqual(trace.deliveries.map((d: any) => d.signature), ['ok_extra_secret', 'mismatch', 'ok']);
        assert.deepEqual(trace.deliveries[2].results, ['saved_inbound']);
        // The inbox looks up the customer's username once and keeps it.
        const profileCalls: string[] = [];
        globalThis.fetch = (async (input: any, init?: any) => {
            const url = String(input);
            if (!url.startsWith('https://graph.instagram.com/')) return realFetch(input, init);
            profileCalls.push(url);
            return new Response(JSON.stringify({ username: 'khaydarov_sh', id: '555' }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }) as typeof fetch;
        try {
            const convs = (await req('/instagram/conversations')).data;
            assert.ok(JSON.stringify(convs).includes('Salom'));
            assert.equal(convs[0].username, 'khaydarov_sh');
            assert.ok(profileCalls[0].includes('/555?fields=username'));
            assert.equal((await req('/instagram/conversations')).data[0].username, 'khaydarov_sh');
            assert.equal(profileCalls.length, 1);
        } finally { globalThis.fetch = realFetch; }
        // Media is served through the API; links to non-Meta hosts are refused.
        const mediaHook = JSON.stringify({ object: 'instagram', entry: [{ id: '777', time: Date.now(), messaging: [{ sender: { id: '555' }, recipient: { id: '777' }, timestamp: Date.now(), message: { mid: 'm-test-media', attachments: [{ type: 'video', payload: { url: 'https://lookaside.fbsbx.com/ig_messaging_cdn/?asset_id=1', title: 'Yangi treyler' } }, { type: 'image', payload: { url: 'https://evil.example.com/x.jpg' } }] } }] }] });
        assert.equal((await fetch(base + '/instagram/webhook', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Hub-Signature-256': 'sha256=' + createHmac('sha256', 'test-secret').update(mediaHook).digest('hex') }, body: mediaHook })).status, 200);
        const convId = (await req('/instagram/conversations')).data[0].id;
        const mediaMessage = (await req('/instagram/conversations/' + convId + '/messages')).data.find((m: any) => m.attachments?.length === 2);
        assert.ok(mediaMessage);
        assert.equal(mediaMessage.attachments[0].title, 'Yangi treyler');
        globalThis.fetch = (async (input: any, init?: any) => {
            const url = String(input);
            if (!url.startsWith('https://lookaside.fbsbx.com/')) return realFetch(input, init);
            const res = new Response(new Uint8Array([1, 2, 3, 4]), { status: 200, headers: { 'Content-Type': 'video/mp4', 'Content-Length': '4' } });
            Object.defineProperty(res, 'url', { value: url });
            return res;
        }) as typeof fetch;
        try {
            const media = await fetch(base + '/instagram/messages/' + mediaMessage.id + '/attachments/0', { headers: { Authorization: 'Bearer ' + token } });
            assert.equal(media.status, 200);
            assert.equal(media.headers.get('content-type'), 'video/mp4');
            assert.deepEqual([...new Uint8Array(await media.arrayBuffer())], [1, 2, 3, 4]);
            assert.equal((await fetch(base + '/instagram/messages/' + mediaMessage.id + '/attachments/1', { headers: { Authorization: 'Bearer ' + token } })).status, 404);
            assert.equal((await fetch(base + '/instagram/messages/' + mediaMessage.id + '/attachments/0')).status, 401);
        } finally { globalThis.fetch = realFetch; }
        // Comments: a webhook comment on a Reel, a pulled thread, a public reply, a Direct reply.
        const commentHook = JSON.stringify({ object: 'instagram', entry: [{ id: '777', time: Math.floor(Date.now() / 1000), changes: [{ field: 'comments', value: { id: '9001', text: 'Narxi qancha?', from: { id: '4242', username: 'mijoz_ali' }, media: { id: '5001', media_product_type: 'REELS' } } }] }] });
        assert.equal((await fetch(base + '/instagram/webhook', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Hub-Signature-256': 'sha256=' + createHmac('sha256', 'test-secret').update(commentHook).digest('hex') }, body: commentHook })).status, 200);
        let comments = (await req('/instagram/comments')).data;
        assert.equal(comments.unanswered, 1); assert.equal(comments.media[0].productType, 'REELS'); assert.equal(comments.media[0].comments[0].username, 'mijoz_ali');
        const igCalls: { url: string; body: string }[] = [];
        globalThis.fetch = (async (input: any, init?: any) => {
            const url = String(input);
            if (url.startsWith('https://scontent.cdninstagram.com/')) return new Response(new Uint8Array([0, 0, 0, 24, 102, 116, 121, 112]), { status: 200, headers: { 'Content-Type': 'video/mp4' } });
            if (!url.startsWith('https://graph.instagram.com/')) return realFetch(input, init);
            igCalls.push({ url, body: String(init?.body || '') });
            const path = new URL(url).pathname;
            const body = path.endsWith('/777/media') ? { data: [{ id: '5001', caption: 'Yangi treyler', media_type: 'VIDEO', media_product_type: 'REELS', thumbnail_url: 'https://scontent.cdninstagram.com/t.jpg', permalink: 'https://www.instagram.com/reel/abc/', timestamp: new Date().toISOString(), comments_count: 2 }] }
                : path.endsWith('/5001/comments') ? { data: [{ id: '9002', text: 'Lizing bormi?', username: 'mijoz_vali', from: { id: '4343', username: 'mijoz_vali' }, timestamp: new Date().toISOString(), replies: { data: [{ id: '9003', text: 'Ha, bor', username: 'uzautotrailer_official', from: { id: '777' }, timestamp: new Date().toISOString() }] } }] }
                : path.endsWith('/5001') ? { media_type: 'VIDEO', media_url: 'https://scontent.cdninstagram.com/v.mp4' }
            : path.endsWith('/replies') ? { id: '9004' }
                : path.endsWith('/777/messages') ? { recipient_id: '4242', message_id: 'mm1' }
                : { success: true };
            return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }) as typeof fetch;
        try {
            comments = (await req('/instagram/comments?sync=1')).data;
            assert.equal(comments.syncError, '');
            const reel = comments.media.find((m: any) => m.mediaId === '5001');
            assert.equal(reel.caption, 'Yangi treyler'); assert.equal(reel.comments.length, 2); assert.equal(reel.comments.find((c: any) => c.id === '9001').waiting, true);
            assert.equal(reel.comments.find((c: any) => c.id === '9002').answered, true);
            assert.equal(comments.unanswered, 1);
            assert.equal((await req('/instagram/comments/9001/reply', 'POST', { text: 'Direct’ga yozdik' })).status, 201);
            assert.ok(igCalls.some(c => c.url.includes('/9001/replies') && c.body.includes('Direct')));
            assert.equal((await req('/instagram/comments')).data.unanswered, 0);
            assert.equal((await req('/instagram/comments/9001/private-reply', 'POST', { text: 'Narxi: 100 mln' })).status, 201);
            assert.ok(igCalls.some(c => c.url.endsWith('/777/messages') && c.body.includes('"comment_id":"9001"')));
            assert.equal((await req('/instagram/comments/9001/private-reply', 'POST', { text: 'yana' })).status, 409);
            assert.equal((await req('/instagram/comments/9002/hide', 'POST', { hidden: true })).status, 201);
            assert.ok(igCalls.some(c => c.url.includes('/9002?hide=true')));
            const video = await fetch(base + '/instagram/media/5001/content', { headers: { Authorization: 'Bearer ' + token } });
            assert.equal(video.status, 200); assert.equal(video.headers.get('content-type'), 'video/mp4'); assert.equal((await video.arrayBuffer()).byteLength, 8);
            assert.equal((await fetch(base + '/instagram/media/5001/content')).status, 401);
            const link = (await req('/instagram/media/5001/link')).data; assert.equal(link.url, 'https://scontent.cdninstagram.com/v.mp4'); assert.equal(link.video, true);
        } finally { globalThis.fetch = realFetch; }
        process.env.INSTAGRAM_LOGIN_MODE = 'unified';
        const switched = (await req('/instagram/status')).data;
        assert.equal(switched.setupReady, false); assert.equal(switched.needsReconnect, true); assert.equal(switched.connected, false);
        await req('/instagram/disconnect', 'POST', {});
        process.env.INSTAGRAM_CONFIG_ID = '999';
        const fbUrl = new URL((await req('/instagram/connect')).data.url);
        assert.equal(fbUrl.origin + fbUrl.pathname, 'https://www.facebook.com/dialog/oauth');
        assert.equal(fbUrl.searchParams.get('config_id'), '999');
        for (const key of ['INSTAGRAM_APP_ID', 'INSTAGRAM_APP_SECRET', 'INSTAGRAM_REDIRECT_URI', 'INSTAGRAM_WEBHOOK_VERIFY_TOKEN', 'INSTAGRAM_TOKEN_ENCRYPTION_KEY', 'INSTAGRAM_LOGIN_MODE', 'INSTAGRAM_CONFIG_ID']) delete process.env[key];
        assert.equal((await req('/admin/users')).status,200);
        assert.equal((await req('/admin/users','POST',{username:'short',name:'Short',role:'operator',password:'tiny'})).status,400);
        const staff = await req('/admin/users','POST',{username:'operator2',name:'Operator Two',role:'operator',password:'test-operator-password'});
        assert.equal(staff.status,201); assert.equal(staff.data.password_hash,undefined);
        assert.equal((await req('/admin/users','POST',{username:'operator2',name:'Duplicate',role:'admin',password:'another-password'})).status,409);
        assert.equal((await req('/admin/users/1','PUT',{name:'Admin',role:'operator'})).status,400);
        const staffLogin = await req('/auth/login','POST',{username:'operator2',password:'test-operator-password'});token=staffLogin.data.token;
        assert.equal((await req('/admin/users')).status,403);
        assert.equal((await req('/admin/users','POST',{username:'hacker',name:'Not Allowed',role:'admin',password:'long-enough-password'})).status,403);
        assert.equal((await req('/admin/users/1','PUT',{name:'Not Allowed',role:'operator'})).status,403);
        token=adminToken;
        assert.equal((await req('/admin/users/'+staff.data.id,'PUT',{name:'Promoted',role:'admin'})).status,200);
        token=staffLogin.data.token;assert.equal((await req('/admin/users')).status,200);token=adminToken;
        assert.equal((await req('/admin/users/'+staff.data.id,'PUT',{name:'Operator Two',role:'operator',password:'new-operator-password'})).status,200);
        token=staffLogin.data.token;assert.equal((await req('/admin/users')).status,403);token=adminToken;
        assert.equal((await req('/auth/login','POST',{username:'operator2',password:'test-operator-password'})).status,401);
        assert.equal((await req('/auth/login','POST',{username:'operator2',password:'new-operator-password'})).status,201);
        assert.equal((await req('/admin/users')).data.some((u:any)=>'password_hash' in u),false);
        const d = { fullName: 'Test Mijoz', industry: 'Logistika', region: 'Toshkent shahri', city: 'Yashnobod', customerType: 'legal', products: [{ id: 'uat-1', name: 'JAC X200' }], paymentType: 'leasing', offerSent: 'no', phone: '+998901234567', source: 'phone', operatorId: 1 };
        assert.equal((await req('/leads', 'POST', { ...d, fullName: '' })).status, 400);
        const minimal = await req('/leads', 'POST', { fullName: 'Faqat Ism', phone: '+998901239999', source: 'phone', operatorId: 1, customerType: '', paymentType: 'undecided', offerSent: 'no' });
        assert.equal(minimal.status, 201, JSON.stringify(minimal.data)); assert.deepEqual(minimal.data.products, []); assert.equal(minimal.data.region, '');
        token = adminToken; assert.equal((await req('/leads/' + minimal.data.id, 'DELETE')).status, 200);
        assert.equal((await req('/leads', 'POST', { ...d, operatorId: 999 })).status, 400);
        const created = await req('/leads', 'POST', d); assert.equal(created.status, 201); const id = created.data.id; assert.equal(created.data.version, 1);
        assert.equal((await req('/leads')).data.length, 1);
        const update = await req('/leads/' + id, 'PUT', { ...d, status: 'won', amount: 1000000, version: 1 }); assert.equal(update.status, 200); assert.equal(update.data.version, 2);
        assert.equal((await req('/leads/' + id, 'PUT', { ...d, status: 'contacted', version: 1 })).status, 409);
        assert.equal((await req('/leads/' + id, 'PUT', { ...d, status: 'lost', version: 2 })).status, 400);
        const lost = await req('/leads/' + id, 'PUT', { ...d, status: 'lost', rejectionReason: 'expensive', version: 2 }); assert.equal(lost.status, 200);
        const events = await req('/leads/' + id + '/events'); assert.equal(events.data.length, 3); assert.match(events.data[0].description, /won → lost/);
        assert.equal((await req('/leads')).data[0].status, 'lost');

        // Website form: no login, phone normalized, given to the operator with the fewest open leads.
        const site = (body: any) => fetch(base + '/public/site-leads', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: 'https://uzautotrailer.uz' }, body: JSON.stringify(body) });
        const siteRes = await site({ name: 'Sayt Mijoz', phone: '90 111 22 33', source: 'callback', product: 'Trall 60 t', page: '/catalog/trall' });
        assert.equal(siteRes.status, 201);
        assert.equal(siteRes.headers.get('access-control-allow-origin'), 'https://uzautotrailer.uz');
        const siteLead = (await req('/leads')).data.find((l: any) => l.source === 'website');
        assert.ok(siteLead); assert.equal(siteLead.phone, '+998901112233'); assert.equal(siteLead.status, 'new');
        assert.equal(siteLead.operatorId, staff.data.id); assert.equal(siteLead.customerType, ''); assert.match(siteLead.notes, /Qayta qo‘ng‘iroq so‘rovi[\s\S]*Trall 60 t/);
        assert.equal((await site({ name: 'Bot', phone: '901112244', website: 'http://spam' })).status, 201);
        assert.equal((await site({ name: 'Yomon', phone: '12345' })).status, 400);
        const again = await site({ name: 'Sayt Mijoz', phone: '+998 90 111-22-33', source: 'price', message: 'Narxini yuboring' });
        assert.equal(again.status, 201); assert.equal((await again.json()).duplicate, true);
        assert.match((await req('/leads')).data.find((l: any) => l.id === siteLead.id).notes, /Narxini yuboring/);
        assert.equal((await req('/leads')).data.length, 2);
        // The CRM's own endpoints stay closed to the website's origin.
        const preflight = await fetch(base + '/leads', { method: 'OPTIONS', headers: { Origin: 'https://uzautotrailer.uz', 'Access-Control-Request-Method': 'GET' } });
        assert.equal(preflight.headers.get('access-control-allow-origin'), null);

        // Deleting a user hands their leads to someone else and blocks their login.
        assert.equal((await req('/admin/users/1', 'DELETE', {})).status, 400);
        assert.equal((await req('/admin/users/' + staff.data.id, 'DELETE', {})).status, 400);
        const removed = await req('/admin/users/' + staff.data.id, 'DELETE', { transferTo: 1 });
        assert.equal(removed.status, 200); assert.equal(removed.data.transferred, 1);
        assert.equal((await req('/leads')).data.find((l: any) => l.id === siteLead.id).operatorId, 1);
        assert.equal((await req('/auth/login','POST',{username:'operator2',password:'new-operator-password'})).status, 401);
        assert.equal((await req('/admin/users')).data.some((u: any) => u.id === staff.data.id), false);
        assert.equal((await req('/users')).data.some((u: any) => u.id === staff.data.id), false);
        assert.equal((await req('/leads', 'POST', { ...d, phone: '+998901234500', operatorId: staff.data.id })).status, 400);

        // Only administrators can delete a lead; its history goes with it.
        const doomed = await req('/leads', 'POST', { ...d, phone: '+998901234599' }); assert.equal(doomed.status, 201);
        const op3 = await req('/admin/users','POST',{username:'operator3',name:'Operator Three',role:'operator',password:'operator-three-password'});
        token = (await req('/auth/login','POST',{username:'operator3',password:'operator-three-password'})).data.token;
        assert.equal((await req('/leads/' + doomed.data.id, 'DELETE')).status, 403);
        token = adminToken;
        assert.equal((await req('/leads/' + doomed.data.id, 'DELETE')).status, 200);
        assert.equal((await req('/leads/' + doomed.data.id, 'DELETE')).status, 404);
        assert.equal((await req('/leads')).data.some((l: any) => l.id === doomed.data.id), false);
        assert.equal(op3.status, 201);

        // Own profile: read it, rename, change the password only with the current one.
        token = (await req('/auth/login','POST',{username:'operator3',password:'operator-three-password'})).data.token;
        assert.equal((await req('/me')).data.username, 'operator3');
        assert.equal((await req('/me', 'PUT', { name: 'Operator Uch' })).data.name, 'Operator Uch');
        assert.equal((await req('/me', 'PUT', { newPassword: 'brand-new-password-1' })).status, 400);
        assert.equal((await req('/me', 'PUT', { currentPassword: 'wrong-password', newPassword: 'brand-new-password-1' })).status, 400);
        assert.equal((await req('/me', 'PUT', { currentPassword: 'operator-three-password', newPassword: 'short' })).status, 400);
        assert.equal((await req('/me', 'PUT', { role: 'admin' })).status, 400);
        assert.equal((await req('/me', 'PUT', { currentPassword: 'operator-three-password', newPassword: 'brand-new-password-1' })).status, 200);
        assert.equal((await req('/auth/login','POST',{username:'operator3',password:'operator-three-password'})).status, 401);
        const relog = await req('/auth/login','POST',{username:'operator3',password:'brand-new-password-1'}); assert.equal(relog.status, 201); assert.equal(relog.data.user.name, 'Operator Uch');
        await req('/me', 'PUT', { currentPassword: 'brand-new-password-1', newPassword: 'operator-three-password' });
        token = adminToken;

        // Sales department: the call centre hands a lead to a sales manager, who sees only their own leads.
        const sales1 = await req('/admin/users','POST',{username:'sales1',name:'Sotuv Bir',role:'sales',password:'sales-one-password'}); assert.equal(sales1.status, 201);
        const sales2 = await req('/admin/users','POST',{username:'sales2',name:'Sotuv Ikki',role:'sales',password:'sales-two-password'}); assert.equal(sales2.status, 201);
        const mine = await req('/leads', 'POST', { ...d, phone: '+998901230001' }); const other = await req('/leads', 'POST', { ...d, phone: '+998901230002' });
        token = (await req('/auth/login','POST',{username:'operator3',password:'operator-three-password'})).data.token;
        assert.equal((await req('/leads/' + mine.data.id, 'PUT', { ...d, phone: '+998901230001', salesManagerId: op3.data.id, version: 1 })).status, 400); // not a sales user
        const handed = await req('/leads/' + mine.data.id, 'PUT', { ...d, phone: '+998901230001', salesManagerId: sales1.data.id, version: 1 });
        assert.equal(handed.status, 200); assert.equal(handed.data.salesStage, 'assigned'); assert.ok(handed.data.handedOffAt);
        const opMove = await req('/leads/' + mine.data.id, 'PUT', { ...payloadOf(handed.data), salesStage: 'contract' });
        assert.equal(opMove.status, 200); assert.equal(opMove.data.salesStage, 'assigned'); // operators see the sales stage read-only
        await req('/leads/' + other.data.id, 'PUT', { ...d, phone: '+998901230002', salesManagerId: sales2.data.id, version: 1 });
        token = (await req('/auth/login','POST',{username:'sales1',password:'sales-one-password'})).data.token;
        const salesLeads = (await req('/leads')).data; assert.deepEqual(salesLeads.map((l: any) => l.id), [mine.data.id]);
        assert.equal((await req('/leads/' + other.data.id + '/events')).status, 404);
        assert.equal((await req('/leads/' + other.data.id, 'PUT', { ...d, phone: '+998901230002', version: 2 })).status, 404);
        assert.equal((await req('/calls')).status, 403); assert.equal((await req('/instagram/conversations')).status, 403); assert.equal((await req('/admin/users')).status, 403);
        const moved = await req('/leads/' + mine.data.id, 'PUT', { ...payloadOf(opMove.data), salesStage: 'quote', salesManagerId: sales2.data.id });
        assert.equal(moved.status, 200); assert.equal(moved.data.salesStage, 'quote'); assert.equal(moved.data.salesManagerId, sales1.data.id); // cannot pass it on
        assert.equal((await req('/leads/' + mine.data.id, 'PUT', { ...payloadOf(moved.data), salesStage: 'lost' })).status, 400);
        const keep = await req('/leads/' + mine.data.id, 'PUT', { ...d, phone: '+998901230001', notes: 'eski mijoz', version: moved.data.version }); // fields left out stay
        assert.equal(keep.data.salesStage, 'quote'); assert.equal(keep.data.salesManagerId, sales1.data.id);
        assert.match((await req('/leads/' + mine.data.id + '/events')).data[1].description, /Yo‘naltirildi → Hisob/);
        token = adminToken;
        assert.equal((await req('/leads')).data.filter((l: any) => l.salesManagerId).length, 2);

        // PBX: signed events, missed calls become call-backs, the call log and recordings.
        process.env.PBX_EVENT_SECRET = 'e'.repeat(40); process.env.PBX_SIP_SECRET = 's'.repeat(40);
        process.env.PBX_WS_URL = 'wss://pbx.example.uz:8089/ws'; process.env.PBX_SIP_DOMAIN = 'pbx.example.uz'; process.env.PBX_RECORDINGS_URL = 'https://pbx.example.uz/recordings';
        assert.deepEqual((await req('/pbx/me')).data, { enabled: false, reason: 'no_extension' });
        assert.equal((await req('/admin/users/1', 'PUT', { name: 'Admin', role: 'admin', sipExtension: '1001' })).status, 200);
        assert.equal((await req('/admin/users/' + op3.data.id, 'PUT', { name: 'Operator Three', role: 'operator', sipExtension: '1001' })).status, 409);
        const me = (await req('/pbx/me')).data; assert.equal(me.enabled, true); assert.equal(me.extension, '1001'); assert.equal(me.password.length, 24);
        const pbx = (body: any, secret = 'e'.repeat(40)) => { const raw = JSON.stringify(body); return fetch(base + '/pbx/events', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-PBX-Signature': 'sha256=' + createHmac('sha256', secret).update(raw).digest('hex') }, body: raw }); };
        assert.equal((await pbx({ event: 'start', callId: 'x1', direction: 'inbound', phone: '998935550000' }, 'wrong-secret-wrong-secret-wrong-secret!!')).status, 401);
        // unknown number, nobody answers -> a new lead with a call-back for now
        assert.equal((await pbx({ event: 'start', callId: 'c1', direction: 'inbound', phone: '998935550000' })).status, 200);
        assert.equal((await pbx({ event: 'end', callId: 'c1', direction: 'inbound', phone: '998935550000', status: 'missed', duration: 0 })).status, 200);
        const missedLead = (await req('/leads')).data.find((l: any) => l.phone === '+998935550000');
        assert.ok(missedLead); assert.equal(missedLead.source, 'phone'); assert.ok(missedLead.followUpAt); assert.match(missedLead.notes, /javobsiz qo‘ng‘iroq/);
        // the same customer calls again and is answered by extension 1001 -> logged on that lead, no new lead
        await pbx({ event: 'start', callId: 'c2', direction: 'inbound', phone: '+998 93 555 00 00' });
        await pbx({ event: 'answer', callId: 'c2', direction: 'inbound', phone: '+998935550000', extension: '1001' });
        await pbx({ event: 'end', callId: 'c2', direction: 'inbound', phone: '+998935550000', extension: '1001', status: 'answered', duration: 95, recording: 'c2.mp3' });
        assert.equal((await req('/leads')).data.filter((l: any) => l.phone === '+998935550000').length, 1);
        const log = (await req('/calls?leadId=' + missedLead.id)).data;
        assert.equal(log.length, 2); assert.equal(log[0].status, 'answered'); assert.equal(log[0].duration, 95); assert.equal(log[0].operator, 'Admin'); assert.equal(log[0].hasRecording, true);
        // recordings are fetched from the PBX with a signed link
        let asked = '';
        globalThis.fetch = (async (input: any, init?: any) => {
            const url = String(input);
            if (!url.startsWith('https://pbx.example.uz/')) return realFetch(input, init);
            asked = url;
            return new Response(new Uint8Array([7, 7, 7]), { status: 200, headers: { 'Content-Type': 'audio/mpeg' } });
        }) as typeof fetch;
        try {
            const audio = await fetch(base + '/calls/' + log[0].id + '/recording', { headers: { Authorization: 'Bearer ' + token } });
            assert.equal(audio.status, 200); assert.equal(audio.headers.get('content-type'), 'audio/mpeg');
            assert.match(asked, /^https:\/\/pbx\.example\.uz\/recordings\/c2\.mp3\?md5=[A-Za-z0-9_-]{22}&expires=\d+$/);
        } finally { globalThis.fetch = realFetch; }
        // the whole log with filters; the first missed call was answered later, so no call back is needed
        const all = (await req('/calls')).data; assert.equal(all.length, 2); assert.equal(all[0].leadName, missedLead.fullName);
        const missedOnly = (await req('/calls?missed=1')).data; assert.equal(missedOnly.length, 1); assert.equal(missedOnly[0].needsCallback, false);
        assert.equal((await req('/calls?direction=outbound')).data.length, 0);
        assert.equal((await req('/calls?phone=93 555')).data.length, 2);
        await pbx({ event: 'start', callId: 'c3', direction: 'inbound', phone: '998901112299' });
        await pbx({ event: 'end', callId: 'c3', direction: 'inbound', phone: '998901112299', status: 'missed' });
        assert.equal((await req('/calls/missed-count')).data.count, 1);
        for (const key of ['PBX_EVENT_SECRET', 'PBX_SIP_SECRET', 'PBX_WS_URL', 'PBX_SIP_DOMAIN', 'PBX_RECORDINGS_URL']) delete process.env[key];
        // A CallFlow account for the browser phone: the password is kept encrypted and only given to its user.
        const setSip = await req('/admin/users/1', 'PUT', { name: 'Admin', role: 'admin', sipLogin: 't67_1001_d1', sipPassword: 'sip-secret-1' });
        assert.equal(setSip.status, 200); assert.equal(setSip.data.sipLogin, 't67_1001_d1'); assert.equal(setSip.data.hasSipPassword, true); assert.equal(JSON.stringify(setSip.data).includes('sip-secret-1'), false);
        assert.equal(JSON.stringify((await req('/admin/users')).data).includes('sip-secret-1'), false);
        assert.equal((await req('/admin/users/' + op3.data.id, 'PUT', { name: 'Operator Three', role: 'operator', sipLogin: 't67_1001_d1' })).status, 409);
        const provider = (await req('/pbx/me')).data;
        assert.deepEqual(provider, { enabled: true, provider: 'callflow', wsUrl: 'wss://sip.callflow.uz/ws', domain: 'sip.callflow.uz', extension: 't67_1001_d1', password: 'sip-secret-1', record: true });
        // the browser reports the call when it ends, then uploads its recording
        const web = await req('/calls/web', 'POST', { sipCallId: 'abc1', direction: 'outbound', phone: '935550000', status: 'answered', durationSec: 42 });
        assert.equal(web.status, 201);
        assert.equal((await req('/calls/web', 'POST', { sipCallId: 'abc1', direction: 'outbound', phone: '935550000', status: 'answered', durationSec: 42 })).data.id, web.data.id);
        const webRow = (await req('/calls?leadId=' + missedLead.id)).data.find((c: any) => c.id === web.data.id);
        assert.equal(webRow.duration, 42); assert.equal(webRow.extension, 't67_1001_d1'); assert.equal(webRow.hasRecording, false);
        const sound = new Uint8Array(300).fill(9);
        const up = (type: string) => fetch(base + '/calls/' + web.data.id + '/audio', { method: 'POST', headers: { 'Content-Type': type, Authorization: 'Bearer ' + token }, body: sound });
        assert.equal((await up('text/plain')).status, 400);
        assert.equal((await up('audio/webm;codecs=opus')).status, 201);
        const played = await fetch(base + '/calls/' + web.data.id + '/recording', { headers: { Authorization: 'Bearer ' + token } });
        assert.equal(played.status, 200); assert.equal(played.headers.get('content-type'), 'audio/webm'); assert.equal((await played.arrayBuffer()).byteLength, 300);
        // a missed inbound call from the browser phone becomes a call-back like the PBX ones
        await req('/calls/web', 'POST', { sipCallId: 'abc2', direction: 'inbound', phone: '+998 90 777 66 55', status: 'missed' });
        assert.ok((await req('/leads')).data.find((l: any) => l.phone === '+998907776655' && l.followUpAt));
        // the same call missed by a second operator of the group is not logged twice
        const twin = await req('/calls/web', 'POST', { sipCallId: 'abc3', direction: 'inbound', phone: '907776655', status: 'missed' });
        assert.equal(twin.data.duplicate, true); assert.equal((await req('/calls?phone=907776655')).data.length, 1);
        // clearing the login forgets the password
        const cleared = await req('/admin/users/1', 'PUT', { name: 'Admin', role: 'admin', sipLogin: '' });
        assert.equal(cleared.data.sipLogin, null); assert.equal(cleared.data.hasSipPassword, false);
        assert.equal((await req('/pbx/me')).data.enabled, false);
    } finally { await app.close(); await pool.end(); }
});
