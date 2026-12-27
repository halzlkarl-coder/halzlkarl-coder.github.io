-- Daheim, Datenbank Version 1. Einmal im SQL Editor ausführen. Nochmal ausführen schadet nicht.
-- Alle Tabellen liegen in einem eigenen Bereich, der von außen nicht erreichbar ist.
-- Der einzige Zugang ist die Funktion public.daheim, und die prüft jedes Recht.
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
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
alter table fam.familie enable row level security;
alter table fam.konto enable row level security;
alter table fam.sitzung enable row level security;
alter table fam.einladung enable row level security;
alter table fam.eintrag enable row level security;

create or replace function fam.hash(t text) returns text language sql immutable as $$ select encode(sha256(convert_to(t,'UTF8')),'hex') $$;
create or replace function fam.zufall(n int) returns text language sql volatile as $$ select encode(extensions.gen_random_bytes(n),'hex') $$;
create or replace function fam.bereich(a text) returns text language sql immutable as $$
  select case a when 'einkauf' then 'einkauf' when 'wahl' then 'wahl' when 'vorschlag' then 'wahl' when 'plan' then 'plan' when 'gericht' then 'plan' when 'meldung' then 'meldung' end $$;
-- 0 = nichts, 1 = nur schauen, 2 = mitmachen, 3 = alles
create or replace function fam.recht(k fam.konto, b text) returns int language sql stable as $$
  select case when b is null then 0 when k.rolle='chef' then 3 else coalesce((k.rechte->>b)::int,0) end $$;
create or replace function fam.rechte_ok(r jsonb) returns jsonb language sql immutable as $$
  select jsonb_object_agg(b, case when r->>b in('0','1','2','3') then (r->>b)::int else 0 end) from unnest(array['einkauf','wahl','plan','meldung']) b $$;
create or replace function fam.anmelden(kid text) returns text language plpgsql as $$
declare t text:=fam.zufall(32); begin
  insert into fam.sitzung(hash,konto) values(fam.hash(t),kid); update fam.konto set zuletzt=now(),fehl=0,fehl_bis=null where id=kid; return t; end $$;
create or replace function fam.name_ok(n text) returns text language sql immutable as $$ select nullif(left(regexp_replace(trim(coalesce(n,'')),'\s+',' ','g'),24),'') $$;

create or replace function fam.aendern(k fam.konto, o jsonb) returns text language plpgsql as $$
declare i text:=o->>'id'; a text:=o->>'art'; d jsonb:=coalesce(o->'d','{}'::jsonb); st text:=o->>'st'; e fam.eintrag; r int; w fam.eintrag; eigen boolean; feld text;
begin
  if i is null or i !~ '^[a-z0-9]{8,40}$' then return 'ungültig'; end if;
  r:=fam.recht(k,fam.bereich(a)); if r<1 then return 'Dafür hast du kein Recht'; end if;
  if jsonb_typeof(d)<>'object' or length(d::text)>6000 then return 'Der Eintrag ist zu lang'; end if;
  select * into e from fam.eintrag where id=i for update;
  if found and e.art<>a then return 'ungültig'; end if;
  if e.id is not null then eigen:=e.von=k.id; end if;
  if st is not null then
    if e.id is null or e.weg then return null; end if;
    if st='stimme' and a='vorschlag' then feld:='stimmen'; if r<2 then return 'Du darfst hier nur zuschauen'; end if;
      select * into w from fam.eintrag where id=e.daten->>'w'; if w.id is null or w.weg or w.daten?'sieger' then return 'Die Abstimmung ist schon zu Ende'; end if;
    elsif st='antwort' and a='meldung' then feld:='antworten'; if r<2 then return 'Du darfst hier nur zuschauen'; end if;
    elsif st='gesehen' and a='meldung' then feld:='gesehen';
    else return 'ungültig'; end if;
    d:=coalesce(e.daten->feld,'{}'::jsonb)-k.id;
    if coalesce(o->>'an','')<>'' then d:=d||jsonb_build_object(k.id,left(o->>'an',40)); end if;
    update fam.eintrag set daten=jsonb_set(daten,array[feld],d),rev=nextval('fam.rev'),geaendert=now() where id=i; return null;
  end if;
  if r<2 then return 'Du darfst hier nur zuschauen'; end if;
  d:=d-array['stimmen','antworten','gesehen'];
  if e.id is null then
    if coalesce((o->>'weg')::boolean,false) then return null; end if;
    if r<3 and a in('wahl','plan','gericht') then return 'Dafür hast du kein Recht'; end if;
    if a='vorschlag' then select * into w from fam.eintrag where id=d->>'w'; if w.id is null or w.weg or w.daten?'sieger' then return 'Die Abstimmung ist schon zu Ende'; end if; end if;
    if (select count(*) from fam.eintrag)>20000 then return 'Der Speicher ist voll'; end if;
    insert into fam.eintrag(id,art,daten,von,rev) values(i,a,d,k.id,nextval('fam.rev')); return null;
  end if;
  if o?'weg' then
    if r<3 and not eigen then return 'Das darf nur, wer es eingetragen hat'; end if;
    update fam.eintrag set weg=(o->>'weg')::boolean,rev=nextval('fam.rev'),geaendert=now() where id=i; return null;
  end if;
  if e.weg then return null; end if;
  if a='meldung' then return 'Meldungen kann man nicht ändern'; end if;
  if r<3 and not eigen and not(a='einkauf' and d-'ok'='{}'::jsonb) then return 'Das darf nur, wer es eingetragen hat'; end if;
  if a='vorschlag' then d:=d-'w'; end if;
  update fam.eintrag set daten=daten||d,rev=nextval('fam.rev'),geaendert=now() where id=i; return null;
end $$;

create or replace function public.daheim(was text, p jsonb default '{}') returns jsonb language plpgsql security definer set search_path=fam,extensions,pg_temp as $$
declare k fam.konto; z fam.konto; v fam.einladung; n text; t text; o jsonb; f text; ab jsonb:='[]'; seit bigint; erg jsonb; hs text;
begin
  p:=coalesce(p,'{}'); if length(p::text)>400000 then return jsonb_build_object('fehler','Zu viel auf einmal'); end if;
  if was='status' then return jsonb_build_object('version',1,'fertig',exists(select 1 from fam.konto)); end if;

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
    return erg||jsonb_build_object('ab',ab,'familie',(select name from fam.familie),
      'ich',jsonb_build_object('id',k.id,'name',k.name,'rolle',k.rolle,'farbe',k.farbe,'bis',k.bis,'rechte',(select jsonb_object_agg(b,fam.recht(k,b)) from unnest(array['einkauf','wahl','plan','meldung']) b)),
      'konten',(select jsonb_agg(jsonb_build_object('id',c.id,'name',c.name,'farbe',c.farbe,'rolle',c.rolle)||case when k.rolle='chef' then jsonb_build_object('rechte',c.rechte,'bis',c.bis,'gesperrt',c.gesperrt,'zuletzt',c.zuletzt) else '{}' end order by c.erstellt) from fam.konto c),
      'einl',case when k.rolle='chef' then (select coalesce(jsonb_agg(jsonb_build_object('id',id,'rolle',rolle,'bis',bis,'fuer',konto) order by erstellt),'[]') from fam.einladung where bis>now()) end);
  end if;
  if was='abmelden' then delete from fam.sitzung where case when p->>'alle'='true' then konto=k.id and hash<>hs else hash=hs end; return '{"ok":true}'; end if;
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

-- Notfall, nur hier im SQL Editor: select fam.neues_passwort('Name','neues Passwort');
create or replace function fam.neues_passwort(n text, neu text) returns text language plpgsql as $$ begin
  update fam.konto set pw=extensions.crypt(neu,extensions.gen_salt('bf',10)),gesperrt=false,fehl=0,fehl_bis=null where nk=lower(n);
  return case when found then 'Passwort geändert' else 'Diesen Namen gibt es nicht' end; end $$;

revoke all on all tables in schema fam from public;
revoke all on all functions in schema fam from public;
revoke all on function public.daheim(text,jsonb) from public;
grant usage on schema public to anon;
grant execute on function public.daheim(text,jsonb) to anon;
notify pgrst, 'reload schema';
select 'Fertig! Zurück zur App.' as ergebnis;
