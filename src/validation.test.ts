import {test} from 'node:test';
import assert from 'node:assert/strict';
import {leadSchema,normalizeProducts,matchSiteProduct} from './validation';
const base={fullName:'Test Mijoz',industry:'Logistika',region:'Toshkent shahri',city:'Yashnobod',customerType:'legal',products:[{id:'abc',name:'JAC X200'}],paymentType:'leasing',offerSent:'no',phone:'+998 (90) 123-45-67',source:'phone',operatorId:1};
test('Normalizes phone and supplies defaults',()=>{const x=leadSchema.parse(base);assert.equal(x.phone,'+998901234567');assert.equal(x.status,'new')});
test('Lost lead requires rejection reason and other requires explanation',()=>{assert.equal(leadSchema.safeParse({...base,status:'lost'}).success,false);assert.equal(leadSchema.safeParse({...base,status:'lost',rejectionReason:'other'}).success,false);assert.equal(leadSchema.safeParse({...base,status:'lost',rejectionReason:'other',rejectionOther:'Yetkazish muddati'}).success,true);for(const r of ['mistaken','no_answer','not_sales','wrong_phone'])assert.equal(leadSchema.safeParse({...base,status:'lost',rejectionReason:r}).success,true)});
test('Requires name, valid phone and source detail; product and place are optional',()=>{assert.equal(leadSchema.safeParse({...base,products:[],industry:'',region:'',city:''}).success,true);for(const patch of [{fullName:''},{phone:'123'},{source:'other'},{operatorId:-1},{amount:-1},{unexpected:true}])assert.equal(leadSchema.safeParse({...base,...patch}).success,false)});
test('Maps actual UAT camelCase localized titles',()=>{assert.deepEqual(normalizeProducts([{id:'1',titleUz:'Tortuvchi',titleRu:'Тягач'}]),[{id:'1',name:'Tortuvchi'}]);assert.deepEqual(normalizeProducts({data:[{id:2,titleUz:'',titleRu:'Полуприцеп'}]}),[{id:'2',name:'Полуприцеп'}]);assert.throws(()=>normalizeProducts({error:'failure'}))});
test('Matches the website vehicle to a catalog product in uz, ru or en, or by page link',()=>{
 const rows=[
  {id:'a',slug:'jac-x200-bortovoy',titleUz:'JAC X200 modeli mini-yuk avtomobili — bortli',titleRu:'Мини-грузовик модель – JAC X200 (бортовой) ',titleEn:'JAC X200 Mini Truck — Flatbed'},
  {id:'b',slug:'jac-x200-promtovarnyy-furgon',titleUz:'JAC X200 modeli mini-yuk avtomobili — izotermik furgon',titleRu:'Мини-грузовик модель – JAC X200 (промтоварный) ',titleEn:'JAC X200 Mini Truck — Box Van'},
  {id:'c',slug:'jac-w5082x200-shassi-odnoryadnyy',titleUz:'JAC W 5082×200 bir qatorli shassi',titleRu:'JAC W 5082х200 шасси однорядный',titleEn:'JAC W 5082×200 Single-Row Chassis'}];
 assert.equal(matchSiteProduct(rows,'Техника: Мини-грузовик модель - JAC X200 (промтоварный)\nNarx: 275 520 000')?.id,'b');
 assert.equal(matchSiteProduct(rows,'Texnika: JAC X200 modeli mini-yuk avtomobili — bortli')?.id,'a');
 assert.equal(matchSiteProduct(rows,'Vehicle: JAC W 5082x200 Single-Row Chassis')?.id,'c');
 assert.equal(matchSiteProduct(rows,'Sahifa: https://uzautotrailer.uz/product/jac-x200-promtovarnyy-furgon/')?.name,'JAC X200 modeli mini-yuk avtomobili — izotermik furgon');
 assert.equal(matchSiteProduct(rows,'Qayta qo‘ng‘iroq qiling'),null);
});
