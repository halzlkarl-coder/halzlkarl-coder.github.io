-- Daheim, Datenbank Version 4. Im SQL Editor ausführen. Nochmal ausführen schadet nicht, alle Daten bleiben.
-- Alle Tabellen liegen in einem eigenen Bereich, der von außen nicht erreichbar ist.
-- Der einzige Zugang ist die Funktion public.daheim, und die prüft jedes Recht.
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
create extension if not exists http with schema extensions;
create schema if not exists fam;
revoke all on schema fam from public;

create table if not exists fam.familie(id int primary key default 1 check(id=1), name text not null);
create table if not exists fam.konto(id text primary key, name text not null, nk text not null unique, pw text not null,
  rolle text not null check(rolle in('chef','mitglied','gast')), rechte jsonb not null default '{}', farbe int not null default 0,
  bis timestamptz, gesperrt boolean not null default false, fehl int not null default 0, fehl_bis timestamptz,
  erstellt timestamptz not null default now(), zuletzt timestamptz);
create table if not exists fam.sitzung(hash text primary key, konto text not null references fam.konto on delete cascade, zuletzt timestamptz not null default now());
create table if not exists fam.einladung(id text primary key, hash text not null unique, rolle text not null, rechte jsonb not null default '{}',
  konto_bis timestamptz, konto text references fam.konto on delete cascade, bis timestamptz not null, erstellt timestamptz not null default now());
create table if not exists fam.eintrag(id text primary key, art text not null, daten jsonb not null, von text not null,
  erstellt timestamptz not null default now(), geaendert timestamptz not null default now(), rev bigint not null, weg boolean not null default false);
create index if not exists eintrag_rev on fam.eintrag(rev);
create sequence if not exists fam.rev;
-- Benachrichtigungen
create table if not exists fam.schluessel(id int primary key default 1 check(id=1), d numeric not null, pub bytea not null);
create table if not exists fam.schein(aud text primary key, jwt text not null, bis timestamptz not null);
create table if not exists fam.abo(id text primary key, sitzung text not null references fam.sitzung(hash) on delete cascade, konto text not null references fam.konto on delete cascade,
  ziel text not null unique, p256 bytea not null, auth bytea not null, status int, am timestamptz not null default now());
create table if not exists fam.wecken(id bigint generated always as identity primary key, abo text not null references fam.abo on delete cascade, daten text not null, am timestamptz not null default now());
create table if not exists fam.erinnert(tag date primary key);
alter table fam.erinnert enable row level security;
alter table fam.schluessel enable row level security;
alter table fam.schein enable row level security;
alter table fam.abo enable row level security;
alter table fam.wecken enable row level security;
alter table fam.familie enable row level security;
alter table fam.konto enable row level security;
alter table fam.sitzung enable row level security;
alter table fam.einladung enable row level security;
alter table fam.eintrag enable row level security;

create or replace function fam.hash(t text) returns text language sql immutable as $$ select encode(sha256(convert_to(t,'UTF8')),'hex') $$;
create or replace function fam.zufall(n int) returns text language sql volatile as $$ select encode(extensions.gen_random_bytes(n),'hex') $$;
create or replace function fam.bereich(a text) returns text language sql immutable as $$
  select case a when 'einkauf' then 'einkauf' when 'fav' then 'einkauf' when 'muell' then 'muell' when 'wahl' then 'wahl' when 'vorschlag' then 'wahl' when 'plan' then 'plan' when 'gericht' then 'plan' when 'meldung' then 'meldung' end $$;
-- 0 = nichts, 1 = nur schauen, 2 = mitmachen, 3 = alles
create or replace function fam.recht(k fam.konto, b text) returns int language sql stable as $$
  select case when b is null then 0 when k.rolle='chef' then 3 else coalesce((k.rechte->>b)::int,0) end $$;
create or replace function fam.rechte_ok(r jsonb) returns jsonb language sql immutable as $$
  select jsonb_object_agg(b, case when r->>b in('0','1','2','3') then (r->>b)::int else 0 end) from unnest(array['einkauf','wahl','plan','muell','meldung']) b $$;
create or replace function fam.anmelden(kid text) returns text language plpgsql as $$
declare t text:=fam.zufall(32); begin
  insert into fam.sitzung(hash,konto) values(fam.hash(t),kid); update fam.konto set zuletzt=now(),fehl=0,fehl_bis=null where id=kid; return t; end $$;
create or replace function fam.name_ok(n text) returns text language sql immutable as $$ select nullif(left(regexp_replace(trim(coalesce(n,'')),'\s+',' ','g'),24),'') $$;

-- Web Push nach RFC 8291 und 8292: Kurve P-256, ES256 und AES-128-GCM
create or replace function fam.b2n(b bytea) returns numeric language plpgsql immutable as $$ declare n numeric:=0; i int; begin
  for i in 0..length(b)/4-1 loop n:=n*4294967296+('x'||encode(substr(b,i*4+1,4),'hex'))::bit(32)::bigint; end loop; return n; end $$;
create or replace function fam.n2b(z numeric) returns bytea language plpgsql immutable as $$ declare h text:=''; i int; begin
  for i in 1..8 loop h:=lpad(to_hex(mod(z,4294967296)::bigint),8,'0')||h; z:=div(z,4294967296); end loop; return decode(h,'hex'); end $$;
create or replace function fam.inv(a numeric, m numeric) returns numeric language plpgsql immutable as $$ declare r0 numeric:=m; r1 numeric:=mod(mod(a,m)+m,m); t0 numeric:=0; t1 numeric:=1; q numeric; x numeric; begin
  while r1<>0 loop q:=div(r0,r1); x:=r0-q*r1; r0:=r1; r1:=x; x:=t0-q*t1; t0:=t1; t1:=x; end loop; return mod(mod(t0,m)+m,m); end $$;
create or replace function fam.mal(k numeric, gx numeric default 48439561293906451759052585252797914202762949526041747995844080717082404635286, gy numeric default 36134250956749795798585127919587881956611106672985015071877198253568414405109) returns numeric[] language plpgsql immutable as $$
declare p constant numeric:=115792089210356248762697446949407573530086143415290314195533631308867097853951; b bit(256):=('x'||encode(fam.n2b(k),'hex'))::bit(256); x numeric; y numeric; z numeric:=0; i int; a numeric; s numeric; m numeric; u numeric; h numeric; r numeric; h2 numeric; h3 numeric; v numeric; begin
  for i in 0..255 loop
    if z<>0 then a:=mod(y*y,p); s:=mod(4*x*a,p); u:=mod(z*z,p); m:=mod(3*(x-u)*(x+u),p); z:=mod(2*y*z,p); x:=mod(m*m-2*s,p); y:=mod(m*(s-x)-8*a*a,p); end if;
    if get_bit(b,i)=1 then
      if z=0 then x:=gx; y:=gy; z:=1;
      else u:=mod(z*z,p); h:=mod(gx*u-x,p); r:=mod(mod(gy*u,p)*z-y,p); if h=0 then raise exception 'Kurve'; end if;
        h2:=mod(h*h,p); h3:=mod(h*h2,p); v:=mod(x*h2,p); z:=mod(z*h,p); x:=mod(r*r-h3-2*v,p); y:=mod(r*(v-x)-y*h3,p); end if;
    end if;
  end loop;
  u:=fam.inv(z,p); v:=mod(u*u,p); return array[mod(mod(x*v,p)+p,p),mod(mod(mod(y*v,p)*u,p)+p,p)]; end $$;
create or replace function fam.zahl() returns numeric language sql volatile as $$ select mod(fam.b2n(extensions.gen_random_bytes(40)),115792089210356248762697446949407573529996955224135760342422259061068512044368)+1 $$;
create or replace function fam.b64(b bytea) returns text language sql immutable as $$ select translate(encode(b,'base64'),E'+/=\n','-_') $$;
create or replace function fam.vonb64(t text) returns bytea language sql immutable as $$ select decode(translate(t,'-_','+/')||repeat('=',(4-length(t)%4)%4),'base64') $$;
create or replace function fam.punkt_ok(b bytea) returns boolean language plpgsql immutable as $$ declare p constant numeric:=115792089210356248762697446949407573530086143415290314195533631308867097853951; x numeric; y numeric; begin
  if length(b)<>65 or get_byte(b,0)<>4 then return false; end if; x:=fam.b2n(substr(b,2,32)); y:=fam.b2n(substr(b,34,32));
  return x<p and y<p and mod(y*y-(x*x*x-3*x+41058363725152142129326129780047268409114441015993725554835256314039467401291),p)=0; end $$;
create or replace function fam.schein(a text) returns text language plpgsql as $$
declare j text; d numeric; k numeric; r numeric; s numeric; n constant numeric:=115792089210356248762697446949407573529996955224135760342422259061068512044369; begin
  select jwt into j from fam.schein where aud=a and bis>now()+interval '1 hour'; if j is not null then return j; end if;
  j:=fam.b64(convert_to('{"typ":"JWT","alg":"ES256"}','UTF8'))||'.'||fam.b64(convert_to(json_build_object('aud',a,'exp',floor(extract(epoch from now()))::bigint+43200,'sub','https://halzlkarl-coder.github.io/daheim/')::text,'UTF8'));
  select q.d into d from fam.schluessel q; k:=fam.zahl(); r:=mod((fam.mal(k))[1],n); s:=mod(fam.inv(k,n)*(fam.b2n(sha256(convert_to(j,'UTF8')))+r*d),n);
  j:=j||'.'||fam.b64(fam.n2b(r)||fam.n2b(s)); insert into fam.schein values(a,j,now()+interval '12 hours') on conflict(aud) do update set jwt=excluded.jwt,bis=excluded.bis; return j; end $$;
create or replace function fam.xor(a bytea, b bytea) returns bytea language plpgsql immutable as $$ declare i int; begin for i in 0..length(a)-1 loop a:=set_byte(a,i,get_byte(a,i)#get_byte(b,i)); end loop; return a; end $$;
create or replace function fam.ghash(h bytea, c bytea) returns bytea language plpgsql immutable as $$
declare hb bit(128):=('x'||encode(h,'hex'))::bit(128); r constant bit(128):=('x'||'e1'||repeat('0',30))::bit(128); y bit(128):=repeat('0',128)::bit(128); z bit(128); v bit(128); i int; j int; t text:=''; begin
  for j in 0..length(c)/16-1 loop y:=y#('x'||encode(substr(c,j*16+1,16),'hex'))::bit(128); z:=repeat('0',128)::bit(128); v:=hb;
    for i in 0..127 loop if get_bit(y,i)=1 then z:=z#v; end if; if get_bit(v,127)=1 then v:=(v>>1)#r; else v:=v>>1; end if; end loop; y:=z; end loop;
  for i in 0..3 loop t:=t||lpad(to_hex(substring(y from i*32+1 for 32)::bit(32)::bigint),8,'0'); end loop; return decode(t,'hex'); end $$;
create or replace function fam.packen(ua bytea, au bytea, t text) returns bytea language plpgsql as $$
declare d numeric:=fam.zahl(); q numeric[]; pub bytea; salz bytea:=extensions.gen_random_bytes(16); ikm bytea; prk bytea; cek bytea; nonce bytea; m bytea:=convert_to(t,'UTF8')||'\x02'::bytea; n int; i int; z bytea:=''; ks bytea; c bytea; begin
  q:=fam.mal(d); pub:='\x04'::bytea||fam.n2b(q[1])||fam.n2b(q[2]); q:=fam.mal(d,fam.b2n(substr(ua,2,32)),fam.b2n(substr(ua,34,32)));
  ikm:=extensions.hmac(convert_to('WebPush: info','UTF8')||'\x00'::bytea||ua||pub||'\x01'::bytea,extensions.hmac(fam.n2b(q[1]),au,'sha256'),'sha256'); prk:=extensions.hmac(ikm,salz,'sha256');
  cek:=substr(extensions.hmac(convert_to('Content-Encoding: aes128gcm','UTF8')||'\x0001'::bytea,prk,'sha256'),1,16); nonce:=substr(extensions.hmac(convert_to('Content-Encoding: nonce','UTF8')||'\x0001'::bytea,prk,'sha256'),1,12);
  n:=(length(m)+15)/16; for i in 1..n+1 loop z:=z||nonce||decode(lpad(to_hex(i),8,'0'),'hex'); end loop;
  ks:=extensions.encrypt(z||decode(repeat('00',16),'hex'),cek,'aes-ecb/pad:none'); c:=fam.xor(m,substr(ks,17,length(m)));
  return salz||'\x00001000'::bytea||'\x41'::bytea||pub||c||fam.xor(fam.ghash(substr(ks,(n+1)*16+1,16),c||decode(repeat('00',(16-length(c)%16)%16),'hex')||decode(lpad(to_hex(length(c)*8),32,'0'),'hex')),substr(ks,1,16)); end $$;
-- nur die Push-Server der Browser, sonst nichts
create or replace function fam.ziel_ok(z text) returns boolean language sql immutable as $$ select length(z)<900 and z ~ '^https://(web\.push\.apple\.com|fcm\.googleapis\.com|jmt[0-9]*\.google\.com|updates\.push\.services\.mozilla\.com|[a-z0-9-]+\.notify\.windows\.com)/[^[:space:]@]+$' $$;
create or replace function fam.melden(k fam.konto, bereich text, nur text, titel text, inhalt text) returns void language sql as $$
  insert into fam.wecken(abo,daten) select a.id,json_build_object('t',left(titel,60),'b',left(inhalt,200),'g',bereich)::text from fam.abo a join fam.konto c on c.id=a.konto
  where c.id<>k.id and (nur is null or c.id=nur) and not c.gesperrt and (c.bis is null or c.bis>now()) and fam.recht(c,bereich)>0 and (select count(*) from fam.wecken)<200 $$;
insert into fam.schluessel(id,d,pub) select 1,x.d,'\x04'::bytea||fam.n2b(x.q[1])||fam.n2b(x.q[2]) from (select y.d,fam.mal(y.d) q from (select fam.zahl() d offset 0) y offset 0) x where not exists(select 1 from fam.schluessel);

-- Selbstlernende Favoriten: zählt mit, was wie oft auf die Liste kommt
create or replace function fam.ware(t text) returns text language sql immutable as $$
  select coalesce(nullif(trim(regexp_replace(regexp_replace(lower(trim(t)),'^[\d.,/½¼]+\s*(?:(?:x|stk|stück|liter|l|ml|dag|kg|g|pkg|packungen|packung|pack|flaschen|flasche|dosen|dose|kisten|kiste|becher|bund|sackerl)(?=[\s.]|$)\.?)?\s*',''),'\s+[\d.,]+\s*(?:x|stk|liter|l|ml|dag|kg|g)?$','')),''),lower(trim(t))) $$;
create or replace function fam.lerne(t text, a text, tag date) returns void language plpgsql as $$
declare k text:=fam.ware(t); i text:='fav'||left(md5(fam.ware(t)),20); e fam.eintrag; ab numeric; begin
  if coalesce(k,'')='' then return; end if;
  select * into e from fam.eintrag where id=i for update;
  if e.id is null then insert into fam.eintrag(id,art,daten,von,rev) values(i,'fav',jsonb_build_object('k',k,'t',left(t,80),'a',a,'n',1,'z',tag),'',nextval('fam.rev')); return; end if;
  ab:=tag-(e.daten->>'z')::date; if ab<1 then return; end if;
  update fam.eintrag set daten=daten||jsonb_build_object('t',left(t,80),'a',coalesce(a,daten->>'a'),'n',(daten->>'n')::int+1,'z',tag,'iv',round(case when daten->>'iv' is null then ab else .6*(daten->>'iv')::numeric+.4*ab end,1)),rev=nextval('fam.rev'),geaendert=now() where id=i; end $$;
create or replace function fam.heute() returns date language sql stable as $$ select (now() at time zone 'Europe/Vienna')::date $$;

create or replace function fam.aendern(k fam.konto, o jsonb) returns text language plpgsql as $$
declare i text:=o->>'id'; a text:=o->>'art'; d jsonb:=coalesce(o->'d','{}'::jsonb); st text:=o->>'st'; e fam.eintrag; r int; w fam.eintrag; eigen boolean; feld text;
begin
  if i is null or i !~ '^[a-z0-9]{8,40}$' then return 'ungültig'; end if;
  r:=fam.recht(k,fam.bereich(a)); if r<1 then return 'Dafür hast du kein Recht'; end if;
  if jsonb_typeof(d)<>'object' or length(d::text)>6000 then return 'Der Eintrag ist zu lang'; end if;
  select * into e from fam.eintrag where id=i for update;
  if found and e.art<>a then return 'ungültig'; end if;
  if e.id is not null then eigen:=e.von=k.id; end if;
  if a='fav' then
    if e.id is null or e.weg or r<2 or not(d-array['fest','aus']='{}'::jsonb) or d='{}'::jsonb then return 'ungültig'; end if;
    update fam.eintrag set daten=daten||d,rev=nextval('fam.rev'),geaendert=now() where id=i; return null;
  end if;
  if st is not null then
    if e.id is null or e.weg then return null; end if;
    if st='stimme' and a='vorschlag' then feld:='stimmen'; if r<2 then return 'Du darfst hier nur zuschauen'; end if;
      select * into w from fam.eintrag where id=e.daten->>'w'; if w.id is null or w.weg or w.daten?'sieger' then return 'Die Abstimmung ist schon zu Ende'; end if;
    elsif st='antwort' and a='meldung' then feld:='antworten'; if r<2 then return 'Du darfst hier nur zuschauen'; end if;
    elsif st='gesehen' and a='meldung' then feld:='gesehen';
    else return 'ungültig'; end if;
    d:=coalesce(e.daten->feld,'{}'::jsonb)-k.id;
    if coalesce(o->>'an','')<>'' then d:=d||jsonb_build_object(k.id,left(o->>'an',40)); if feld='antworten' and e.von<>k.id then perform fam.melden(k,'meldung',e.von,k.name||': '||left(o->>'an',40),'Antwort auf: '||(e.daten->>'t')); end if; end if;
    update fam.eintrag set daten=jsonb_set(daten,array[feld],d),rev=nextval('fam.rev'),geaendert=now() where id=i; return null;
  end if;
  if r<2 then return 'Du darfst hier nur zuschauen'; end if;
  d:=d-array['stimmen','antworten','gesehen'];
  if e.id is null then
    if coalesce((o->>'weg')::boolean,false) then return null; end if;
    if r<3 and a in('wahl','plan','gericht','muell') then return 'Dafür hast du kein Recht'; end if;
    if a='vorschlag' then select * into w from fam.eintrag where id=d->>'w'; if w.id is null or w.weg or w.daten?'sieger' then return 'Die Abstimmung ist schon zu Ende'; end if; end if;
    if (select count(*) from fam.eintrag)>20000 then return 'Der Speicher ist voll'; end if;
    insert into fam.eintrag(id,art,daten,von,rev) values(i,a,d,k.id,nextval('fam.rev'));
    if a='meldung' then perform fam.melden(k,'meldung',null,k.name,d->>'t'); elsif a='wahl' then perform fam.melden(k,'wahl',null,'Neue Abstimmung',k.name||' fragt: '||(d->>'t')); elsif a='einkauf' and d->>'t' is not null then perform fam.lerne(d->>'t',d->>'a',fam.heute()); end if; return null;
  end if;
  -- Abstimmung ändern, abschließen, löschen: nur wer sie erstellt hat (gibt es das Konto nicht mehr: der Chef)
  if a='wahl' and not eigen and not(k.rolle='chef' and not exists(select 1 from fam.konto where id=e.von)) then return 'Das kann nur, wer die Abstimmung erstellt hat'; end if;
  if o?'weg' then
    if r<3 and not eigen then return 'Das darf nur, wer es eingetragen hat'; end if;
    update fam.eintrag set weg=(o->>'weg')::boolean,rev=nextval('fam.rev'),geaendert=now() where id=i; return null;
  end if;
  if e.weg then return null; end if;
  if a='meldung' then return 'Meldungen kann man nicht ändern'; end if;
  if r<3 and not eigen and not(a='einkauf' and d-'ok'='{}'::jsonb) then return 'Das darf nur, wer es eingetragen hat'; end if;
  if a='vorschlag' then d:=d-'w'; end if;
  update fam.eintrag set daten=daten||d,rev=nextval('fam.rev'),geaendert=now() where id=i;
  if a='einkauf' and d?'a' then update fam.eintrag set daten=daten||jsonb_build_object('a',d->'a'),rev=nextval('fam.rev') where id='fav'||left(md5(fam.ware(coalesce(d->>'t',e.daten->>'t'))),20); end if;
  return null;
end $$;

create or replace function public.daheim(was text, p jsonb default '{}') returns jsonb language plpgsql security definer set search_path=fam,extensions,pg_temp as $$
declare k fam.konto; z fam.konto; v fam.einladung; n text; t text; o jsonb; f text; ab jsonb:='[]'; seit bigint; erg jsonb; hs text;
begin
  p:=coalesce(p,'{}'); if length(p::text)>400000 then return jsonb_build_object('fehler','Zu viel auf einmal'); end if;
  if was='status' then return jsonb_build_object('version',4,'fertig',exists(select 1 from fam.konto)); end if;

  if was='einrichten' then
    perform pg_advisory_xact_lock(4711);
    if exists(select 1 from fam.konto) then return jsonb_build_object('fehler','Diese Familie ist schon eingerichtet. Bitte anmelden.'); end if;
    n:=fam.name_ok(p->>'name'); if n is null or fam.name_ok(p->>'familie') is null then return jsonb_build_object('fehler','Bitte beide Namen eintragen'); end if;
    if length(coalesce(p->>'pw',''))<8 or octet_length(p->>'pw')>72 then return jsonb_build_object('fehler','Das Passwort braucht mindestens 8 Zeichen'); end if;
    insert into fam.familie(id,name) values(1,fam.name_ok(p->>'familie')) on conflict(id) do update set name=excluded.name;
    t:=fam.zufall(8); insert into fam.konto(id,name,nk,pw,rolle) values(t,n,lower(n),crypt(p->>'pw',gen_salt('bf',10)),'chef');
    return jsonb_build_object('s',fam.anmelden(t));
  end if;

  if was='anmelden' then
    select * into z from fam.konto where nk=lower(fam.name_ok(p->>'name')) for update;
    if z.id is null then perform crypt(left(coalesce(p->>'pw',''),72),gen_salt('bf',10)); return jsonb_build_object('fehler','Name oder Passwort stimmt nicht'); end if;
    if z.fehl_bis>now() then return jsonb_build_object('fehler','Zu viele Versuche. Bitte in 10 Minuten noch einmal.'); end if;
    if z.pw<>crypt(coalesce(p->>'pw',''),z.pw) then
      update fam.konto set fehl=case when fehl>=7 then 0 else fehl+1 end,fehl_bis=case when fehl>=7 then now()+interval '10 minutes' end where id=z.id;
      return jsonb_build_object('fehler','Name oder Passwort stimmt nicht'); end if;
    if z.gesperrt then return jsonb_build_object('fehler','Dieses Konto ist gesperrt'); end if;
    if z.bis<now() then return jsonb_build_object('fehler','Dieses Gastkonto ist abgelaufen'); end if;
    return jsonb_build_object('s',fam.anmelden(z.id));
  end if;

  if was in('einladung','beitreten') then
    select * into v from fam.einladung where hash=fam.hash(coalesce(p->>'code','')) and bis>now() for update;
    if v.id is null then return jsonb_build_object('fehler','Diese Einladung ist abgelaufen oder schon verwendet','ungueltig',true); end if;
    if v.konto is not null then select * into z from fam.konto where id=v.konto; end if;
    if was='einladung' then return jsonb_build_object('familie',(select name from fam.familie),'rolle',v.rolle,'bis',v.konto_bis,'name',z.name); end if;
    if length(coalesce(p->>'pw',''))<8 or octet_length(p->>'pw')>72 then return jsonb_build_object('fehler','Das Passwort braucht mindestens 8 Zeichen'); end if;
    if v.konto is not null then
      update fam.konto set pw=crypt(p->>'pw',gen_salt('bf',10)) where id=v.konto; delete from fam.sitzung where konto=v.konto; t:=v.konto;
    else
      n:=fam.name_ok(p->>'name'); if n is null then return jsonb_build_object('fehler','Bitte deinen Namen eintragen'); end if;
      if exists(select 1 from fam.konto where nk=lower(n)) then return jsonb_build_object('fehler','Diesen Namen gibt es schon. Nimm einen anderen oder melde dich an.'); end if;
      t:=fam.zufall(8); insert into fam.konto(id,name,nk,pw,rolle,rechte,bis,farbe)
        values(t,n,lower(n),crypt(p->>'pw',gen_salt('bf',10)),v.rolle,v.rechte,v.konto_bis,(select count(*) from fam.konto)%8);
    end if;
    delete from fam.einladung where id=v.id; return jsonb_build_object('s',fam.anmelden(t));
  end if;

  -- ab hier nur angemeldet
  hs:=fam.hash(coalesce(p->>'s',''));
  select c.* into k from fam.sitzung s join fam.konto c on c.id=s.konto where s.hash=hs;
  if k.id is null then return jsonb_build_object('fehler','Bitte neu anmelden','raus',true); end if;
  if k.gesperrt then return jsonb_build_object('fehler','Dieses Konto ist gesperrt','raus',true); end if;
  if k.bis<now() then return jsonb_build_object('fehler','Dieses Gastkonto ist abgelaufen','raus',true); end if;
  if k.zuletzt is null or k.zuletzt<now()-interval '1 minute' then update fam.konto set zuletzt=now() where id=k.id; update fam.sitzung set zuletzt=now() where hash=hs; end if;

  if was='sync' then
    if jsonb_typeof(p->'ops')='array' and jsonb_array_length(p->'ops')>0 then
      perform pg_advisory_xact_lock(4712);
      for o in select * from jsonb_array_elements(p->'ops') limit 300 loop
        f:=fam.aendern(k,o); if f is not null then ab:=ab||jsonb_build_array(jsonb_build_object('id',o->>'id','grund',f)); end if;
      end loop;
    elsif random()<.01 and k.rolle<>'gast' then
      perform pg_advisory_xact_lock(4712);
      update fam.eintrag set weg=true,rev=nextval('fam.rev'),geaendert=now() where not weg and geaendert<now()-interval '7 days' and (art='meldung' or art='einkauf' and (daten->>'ok')='true');
      delete from fam.eintrag where weg and geaendert<now()-interval '60 days';
      delete from fam.sitzung where zuletzt<now()-interval '400 days'; delete from fam.einladung where bis<now();
    end if;
    seit:=coalesce((p->>'seit')::bigint,0);
    select jsonb_build_object('rev',coalesce(max(rev),0),'e',coalesce(jsonb_agg(case when weg then jsonb_build_object('id',id,'weg',true) else jsonb_build_object('id',id,'art',art,'d',daten,'von',von,'am',erstellt) end)
      filter(where rev>seit and fam.recht(k,fam.bereich(art))>0 and not(weg and seit=0)),'[]')) into erg from fam.eintrag;
    return erg||jsonb_build_object('v',4,'uhr',to_regclass('cron.job') is not null,'push',(select fam.b64(pub) from fam.schluessel),'wecken',(select count(*) from fam.wecken),'abo',(select jsonb_build_object('status',status) from fam.abo where sitzung=hs limit 1),'ab',ab,'familie',(select name from fam.familie),
      'ich',jsonb_build_object('id',k.id,'name',k.name,'rolle',k.rolle,'farbe',k.farbe,'bis',k.bis,'rechte',(select jsonb_object_agg(b,fam.recht(k,b)) from unnest(array['einkauf','wahl','plan','muell','meldung']) b)),
      'konten',(select jsonb_agg(jsonb_build_object('id',c.id,'name',c.name,'farbe',c.farbe,'rolle',c.rolle)||case when k.rolle='chef' then jsonb_build_object('rechte',c.rechte,'bis',c.bis,'gesperrt',c.gesperrt,'zuletzt',c.zuletzt) else '{}' end order by c.erstellt) from fam.konto c),
      'einl',case when k.rolle='chef' then (select coalesce(jsonb_agg(jsonb_build_object('id',id,'rolle',rolle,'bis',bis,'fuer',konto) order by erstellt),'[]') from fam.einladung where bis>now()) end);
  end if;
  if was='abmelden' then delete from fam.sitzung where case when p->>'alle'='true' then konto=k.id and hash<>hs else hash=hs end; return '{"ok":true}'; end if;
  if was='abo' then
    if not fam.ziel_ok(coalesce(p->>'z','')) or coalesce(p->>'p','') !~ '^[A-Za-z0-9_-]{87}$' or coalesce(p->>'a','') !~ '^[A-Za-z0-9_-]{22}$' or not fam.punkt_ok(fam.vonb64(p->>'p')) then return jsonb_build_object('fehler','Dieser Browser wird nicht unterstützt'); end if;
    delete from fam.abo where sitzung=hs or ziel=p->>'z';
    insert into fam.abo(id,sitzung,konto,ziel,p256,auth) values(fam.zufall(8),hs,k.id,p->>'z',fam.vonb64(p->>'p'),fam.vonb64(p->>'a')); return '{"ok":true}';
  end if;
  if was='abo_weg' then delete from fam.abo where sitzung=hs; return '{"ok":true}'; end if;
  if was='abo_test' then
    if exists(select 1 from fam.wecken w join fam.abo a on a.id=w.abo where a.sitzung=hs) then return '{"ok":true}'; end if;
    insert into fam.wecken(abo,daten) select id,'{"t":"Daheim","b":"Benachrichtigungen funktionieren!","g":"meldung"}' from fam.abo where sitzung=hs; return '{"ok":true}'; end if;
  if was='farbe' then update fam.konto set farbe=greatest(0,least(7,(p->>'farbe')::int)) where id=k.id; return '{"ok":true}'; end if;
  if was='passwort' then
    if k.fehl_bis>now() then return jsonb_build_object('fehler','Zu viele Versuche. Bitte in 10 Minuten noch einmal.'); end if;
    if k.pw<>crypt(coalesce(p->>'alt',''),k.pw) then update fam.konto set fehl=case when fehl>=7 then 0 else fehl+1 end,fehl_bis=case when fehl>=7 then now()+interval '10 minutes' end where id=k.id; return jsonb_build_object('fehler','Das alte Passwort stimmt nicht'); end if;
    if length(coalesce(p->>'neu',''))<8 or octet_length(p->>'neu')>72 then return jsonb_build_object('fehler','Das Passwort braucht mindestens 8 Zeichen'); end if;
    update fam.konto set pw=crypt(p->>'neu',gen_salt('bf',10)) where id=k.id; delete from fam.sitzung where konto=k.id and hash<>hs; return '{"ok":true}';
  end if;

  -- ab hier nur der Chef
  if k.rolle<>'chef' then return jsonb_build_object('fehler','Das darf nur der Chef'); end if;
  perform pg_advisory_xact_lock(4711);
  if was='einladen' then
    if p->>'konto' is not null then select * into z from fam.konto where id=p->>'konto'; if z.id is null then return jsonb_build_object('fehler','Dieses Konto gibt es nicht'); end if; end if;
    n:=coalesce(z.rolle,p->>'rolle'); if n is null or n not in('chef','mitglied','gast') then return jsonb_build_object('fehler','ungültig'); end if;
    if (select count(*) from fam.einladung where bis>now())>=30 then return jsonb_build_object('fehler','Es sind schon 30 Einladungen offen'); end if;
    t:=fam.zufall(16); if z.id is not null then delete from fam.einladung where konto=z.id; end if;
    insert into fam.einladung(id,hash,rolle,rechte,konto_bis,konto,bis) values(fam.zufall(8),fam.hash(t),n,fam.rechte_ok(coalesce(p->'rechte','{}')),case when n='gast' then (p->>'bis')::timestamptz end,z.id,now()+interval '7 days');
    return jsonb_build_object('code',t);
  end if;
  if was='einladung_weg' then delete from fam.einladung where id=p->>'id'; return '{"ok":true}'; end if;
  if was='konto' then
    select * into z from fam.konto where id=p->>'id' for update; if z.id is null then return jsonb_build_object('fehler','Dieses Konto gibt es nicht'); end if;
    if z.rolle='chef' and (p->>'loeschen'='true' or p->>'gesperrt'='true' or p->>'rolle'<>'chef') and not exists(select 1 from fam.konto where rolle='chef' and not gesperrt and id<>z.id) then
      return jsonb_build_object('fehler','Ein Chef muss übrig bleiben'); end if;
    if p->>'loeschen'='true' then delete from fam.konto where id=z.id; return '{"ok":true}'; end if;
    if p->>'rolle' is not null and p->>'rolle' not in('chef','mitglied','gast') then return jsonb_build_object('fehler','ungültig'); end if;
    n:=coalesce(p->>'rolle',z.rolle);
    update fam.konto set rolle=n,rechte=case when p?'rechte' then fam.rechte_ok(p->'rechte') else rechte end,gesperrt=coalesce((p->>'gesperrt')::boolean,gesperrt),
      bis=case when n<>'gast' then null when p?'bis' then (p->>'bis')::timestamptz else bis end where id=z.id;
    return '{"ok":true}';
  end if;
  return jsonb_build_object('fehler','unbekannt');
end $$;

-- Verschickt wartende Benachrichtigungen
create or replace function fam.senden() returns int language plpgsql set search_path=fam,extensions,pg_temp as $$
declare w fam.wecken; a fam.abo; st int; aus timestamptz:=clock_timestamp()+interval '4 seconds'; n int:=0; begin
  delete from fam.wecken where am<now()-interval '2 hours';
  perform http_set_curlopt('CURLOPT_TIMEOUT_MS','2500');
  while clock_timestamp()<aus loop
    delete from fam.wecken where id=(select id from fam.wecken order by id limit 1 for update skip locked) returning * into w; exit when not found;
    select * into a from fam.abo where id=w.abo; continue when not found;
    begin
      select status into st from http(('POST',a.ziel,array[http_header('Authorization','vapid t='||fam.schein(substring(a.ziel from '^https?://[^/]+'))||', k='||(select fam.b64(pub) from fam.schluessel)),
        http_header('Content-Encoding','aes128gcm'),http_header('TTL','14400'),http_header('Urgency','high')],'application/octet-stream',bytea_to_text(fam.packen(a.p256,a.auth,w.daten)))::http_request);
    exception when others then st:=0; end;
    if st in(404,410) then delete from fam.abo where id=a.id; else update fam.abo set status=st where id=a.id; end if; n:=n+1;
  end loop; return n; end $$;
create or replace function public.daheim_klingel(s text) returns jsonb language plpgsql security definer set search_path=fam,extensions,pg_temp set statement_timeout='8s' as $$
declare n int; begin
  if not exists(select 1 from fam.sitzung i join fam.konto c on c.id=i.konto where i.hash=fam.hash(coalesce(s,'')) and not c.gesperrt and (c.bis is null or c.bis>now())) then return jsonb_build_object('fehler','Bitte neu anmelden'); end if;
  n:=fam.senden(); return jsonb_build_object('n',n,'rest',(select count(*) from fam.wecken)); end $$;

-- Müllabfuhr: Erinnerung am Vorabend ab 18 Uhr (Wiener Zeit, Sommer wie Winter)
create or replace function fam.muell_am(d jsonb, tag date) returns boolean language plpgsql immutable as $$
declare t text:=to_char(tag,'YYYY-MM-DD'); w int; begin
  if exists(select 1 from jsonb_each_text(coalesce(d->'statt','{}')) x where x.value=t) then return true; end if;
  if coalesce(d->'statt','{}')?t then return false; end if;
  if coalesce(d->'tage','[]')?t then return true; end if;
  w:=coalesce((d->>'w')::int,0); return w>0 and tag>=(d->>'start')::date and (tag-(d->>'start')::date)%(w*7)=0;
exception when others then return false; end $$;
create or replace function fam.muell_lauf(jetzt timestamptz default now()) returns int language plpgsql as $$
declare l timestamp:=jetzt at time zone 'Europe/Vienna'; m date:=l::date+1; n text[]; t text; begin
  if l::time<'18:00' or l::time>='21:00' or exists(select 1 from fam.erinnert where tag=m) then return 0; end if;
  select array_agg(left(daten->>'t',30) order by daten->>'t') into n from fam.eintrag where art='muell' and not weg and fam.muell_am(daten,m); if n is null then return 0; end if;
  insert into fam.erinnert values(m); delete from fam.erinnert where tag<m-30;
  t:=case when cardinality(n)=1 then n[1] else array_to_string(n[1:cardinality(n)-1],', ')||' und '||n[cardinality(n)] end;
  insert into fam.wecken(abo,daten) select a.id,json_build_object('t','Morgen: '||t,'b','Bitte heute noch hinausstellen.','g','muell')::text from fam.abo a join fam.konto c on c.id=a.konto
    where not c.gesperrt and (c.bis is null or c.bis>now()) and fam.recht(c,'muell')>0;
  return fam.senden(); end $$;

-- Notfall, nur hier im SQL Editor: select fam.neues_passwort('Name','neues Passwort');
create or replace function fam.neues_passwort(n text, neu text) returns text language plpgsql as $$ begin
  update fam.konto set pw=extensions.crypt(neu,extensions.gen_salt('bf',10)),gesperrt=false,fehl=0,fehl_bis=null where nk=lower(n);
  return case when found then 'Passwort geändert' else 'Diesen Namen gibt es nicht' end; end $$;

-- Bestehende Konten: Mitglieder dürfen bei der Müllabfuhr alles, Gäste nichts
update fam.konto set rechte=rechte||jsonb_build_object('muell',case when rolle='gast' then 0 else 3 end) where not rechte?'muell';
update fam.einladung set rechte=rechte||jsonb_build_object('muell',case when rolle='gast' then 0 else 3 end) where not rechte?'muell';
-- Favoriten aus dem lernen, was schon auf der Liste war
do $$ declare e record; begin if not exists(select 1 from fam.eintrag where art='fav') then
  for e in select daten->>'t' t,daten->>'a' a,(erstellt at time zone 'Europe/Vienna')::date g from fam.eintrag where art='einkauf' and daten->>'t' is not null order by erstellt loop perform fam.lerne(e.t,e.a,e.g); end loop; end if; end $$;
-- Der Wecker läuft abends alle 5 Minuten
do $$ begin
  create extension if not exists pg_cron with schema pg_catalog;
  perform cron.schedule('daheim-muell','*/5 15-19 * * *','select fam.muell_lauf()');
  perform cron.schedule('daheim-putzen','17 3 * * *','delete from cron.job_run_details where end_time<now()-interval ''3 days''');
exception when others then raise notice 'Wecker: %',sqlerrm; end $$;

revoke all on all tables in schema fam from public;
revoke all on all functions in schema fam from public;
revoke all on function public.daheim(text,jsonb) from public;
grant usage on schema public to anon;
revoke all on function public.daheim_klingel(text) from public;
grant execute on function public.daheim(text,jsonb) to anon;
grant execute on function public.daheim_klingel(text) to anon;
notify pgrst, 'reload schema';
select case when to_regclass('cron.job') is null then 'Fertig, aber der Wecker für die Müllabfuhr fehlt. Bitte Claude Bescheid geben.' else 'Fertig! Zurück zur App.' end as ergebnis;
