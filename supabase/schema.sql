-- ESCUELA YOLANDA LARA — Supabase SQL listo
-- Ejecutar una sola vez en SQL Editor > New query > Run

create extension if not exists pgcrypto;

do $$ begin
  create type app_role as enum ('superadmin','admin','director','student');
exception when duplicate_object then null;
end $$;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  email text,
  avatar_url text,
  role app_role not null default 'student',
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.classrooms (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  slug text unique not null,
  description text,
  sort_order integer not null default 0,
  color text default '#7a1842',
  active boolean not null default true
);

create table if not exists public.classroom_access (
  user_id uuid not null references public.profiles(id) on delete cascade,
  classroom_id uuid not null references public.classrooms(id) on delete cascade,
  granted_by uuid references public.profiles(id),
  granted_at timestamptz not null default now(),
  primary key (user_id, classroom_id)
);

create table if not exists public.courses (
  id uuid primary key default gen_random_uuid(),
  classroom_id uuid references public.classrooms(id) on delete cascade,
  title text not null,
  description text,
  cover_url text,
  instructor text,
  status text not null default 'draft' check (status in ('draft','published','archived')),
  created_by uuid references public.profiles(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.modules (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  title text not null,
  sort_order integer not null default 0
);

create table if not exists public.lessons (
  id uuid primary key default gen_random_uuid(),
  module_id uuid not null references public.modules(id) on delete cascade,
  title text not null,
  content text,
  video_url text,
  sort_order integer not null default 0,
  published boolean not null default false
);

create table if not exists public.lesson_progress (
  user_id uuid not null references public.profiles(id) on delete cascade,
  lesson_id uuid not null references public.lessons(id) on delete cascade,
  completed boolean not null default false,
  completed_at timestamptz,
  primary key (user_id, lesson_id)
);

create table if not exists public.resources (
  id uuid primary key default gen_random_uuid(),
  classroom_id uuid references public.classrooms(id) on delete cascade,
  title text not null,
  description text,
  category text,
  file_url text,
  file_type text,
  created_by uuid references public.profiles(id),
  created_at timestamptz not null default now()
);

create table if not exists public.live_classes (
  id uuid primary key default gen_random_uuid(),
  classroom_id uuid references public.classrooms(id) on delete cascade,
  title text not null,
  description text,
  instructor text,
  starts_at timestamptz not null,
  meeting_url text,
  recording_url text,
  status text not null default 'scheduled',
  created_by uuid references public.profiles(id),
  created_at timestamptz not null default now()
);

create table if not exists public.events (
  id uuid primary key default gen_random_uuid(),
  classroom_id uuid references public.classrooms(id) on delete cascade,
  title text not null,
  description text,
  starts_at timestamptz not null,
  ends_at timestamptz,
  created_by uuid references public.profiles(id),
  created_at timestamptz not null default now()
);

create table if not exists public.posts (
  id uuid primary key default gen_random_uuid(),
  author_id uuid not null references public.profiles(id) on delete cascade,
  classroom_id uuid references public.classrooms(id) on delete cascade,
  content text not null,
  approved boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.comments (
  id uuid primary key default gen_random_uuid(),
  post_id uuid not null references public.posts(id) on delete cascade,
  author_id uuid not null references public.profiles(id) on delete cascade,
  content text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.announcements (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  content text not null,
  active boolean not null default true,
  created_by uuid references public.profiles(id),
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
alter table public.classrooms enable row level security;
alter table public.classroom_access enable row level security;
alter table public.courses enable row level security;
alter table public.modules enable row level security;
alter table public.lessons enable row level security;
alter table public.lesson_progress enable row level security;
alter table public.resources enable row level security;
alter table public.live_classes enable row level security;
alter table public.events enable row level security;
alter table public.posts enable row level security;
alter table public.comments enable row level security;
alter table public.announcements enable row level security;

create or replace function public.is_staff()
returns boolean
language sql
security definer
set search_path = public
stable
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and active = true
      and role in ('superadmin','admin','director')
  );
$$;

create or replace function public.has_classroom_access(cid uuid)
returns boolean
language sql
security definer
set search_path = public
stable
as $$
  select public.is_staff() or exists (
    select 1 from public.classroom_access
    where user_id = auth.uid() and classroom_id = cid
  );
$$;

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, email, full_name, role, active)
  values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data->>'full_name', ''),
    'student',
    true
  )
  on conflict (id) do update set
    email = excluded.email,
    full_name = coalesce(excluded.full_name, public.profiles.full_name);
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute function public.handle_new_user();

create or replace function public.protect_profile_fields()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_staff() then
    new.role := old.role;
    new.active := old.active;
    new.email := old.email;
  end;
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists protect_profile_fields_trigger on public.profiles;
create trigger protect_profile_fields_trigger
before update on public.profiles
for each row execute function public.protect_profile_fields();

-- Políticas

drop policy if exists "profiles_read" on public.profiles;
create policy "profiles_read" on public.profiles for select to authenticated
using (id = auth.uid() or public.is_staff());

drop policy if exists "profiles_update" on public.profiles;
create policy "profiles_update" on public.profiles for update to authenticated
using (id = auth.uid() or public.is_staff())
with check (id = auth.uid() or public.is_staff());

drop policy if exists "classrooms_read" on public.classrooms;
create policy "classrooms_read" on public.classrooms for select to authenticated
using (active = true);

drop policy if exists "classrooms_staff" on public.classrooms;
create policy "classrooms_staff" on public.classrooms for all to authenticated
using (public.is_staff()) with check (public.is_staff());

drop policy if exists "access_read" on public.classroom_access;
create policy "access_read" on public.classroom_access for select to authenticated
using (user_id = auth.uid() or public.is_staff());

drop policy if exists "access_staff" on public.classroom_access;
create policy "access_staff" on public.classroom_access for all to authenticated
using (public.is_staff()) with check (public.is_staff());

drop policy if exists "courses_read" on public.courses;
create policy "courses_read" on public.courses for select to authenticated
using (public.has_classroom_access(classroom_id));

drop policy if exists "courses_staff" on public.courses;
create policy "courses_staff" on public.courses for all to authenticated
using (public.is_staff()) with check (public.is_staff());

drop policy if exists "modules_read" on public.modules;
create policy "modules_read" on public.modules for select to authenticated
using (exists (
  select 1 from public.courses c
  where c.id = course_id and public.has_classroom_access(c.classroom_id)
));

drop policy if exists "modules_staff" on public.modules;
create policy "modules_staff" on public.modules for all to authenticated
using (public.is_staff()) with check (public.is_staff());

drop policy if exists "lessons_read" on public.lessons;
create policy "lessons_read" on public.lessons for select to authenticated
using (exists (
  select 1 from public.modules m join public.courses c on c.id = m.course_id
  where m.id = module_id and public.has_classroom_access(c.classroom_id)
));

drop policy if exists "lessons_staff" on public.lessons;
create policy "lessons_staff" on public.lessons for all to authenticated
using (public.is_staff()) with check (public.is_staff());

drop policy if exists "progress_own" on public.lesson_progress;
create policy "progress_own" on public.lesson_progress for all to authenticated
using (user_id = auth.uid()) with check (user_id = auth.uid());

drop policy if exists "resources_read" on public.resources;
create policy "resources_read" on public.resources for select to authenticated
using (public.has_classroom_access(classroom_id));

drop policy if exists "resources_staff" on public.resources;
create policy "resources_staff" on public.resources for all to authenticated
using (public.is_staff()) with check (public.is_staff());

drop policy if exists "live_read" on public.live_classes;
create policy "live_read" on public.live_classes for select to authenticated
using (public.has_classroom_access(classroom_id));

drop policy if exists "live_staff" on public.live_classes;
create policy "live_staff" on public.live_classes for all to authenticated
using (public.is_staff()) with check (public.is_staff());

drop policy if exists "events_read" on public.events;
create policy "events_read" on public.events for select to authenticated
using (public.has_classroom_access(classroom_id));

drop policy if exists "events_staff" on public.events;
create policy "events_staff" on public.events for all to authenticated
using (public.is_staff()) with check (public.is_staff());

drop policy if exists "posts_read" on public.posts;
create policy "posts_read" on public.posts for select to authenticated
using (approved = true and (classroom_id is null or public.has_classroom_access(classroom_id)));

drop policy if exists "posts_create" on public.posts;
create policy "posts_create" on public.posts for insert to authenticated
with check (author_id = auth.uid());

drop policy if exists "posts_manage" on public.posts;
create policy "posts_manage" on public.posts for all to authenticated
using (public.is_staff()) with check (public.is_staff());

drop policy if exists "comments_read" on public.comments;
create policy "comments_read" on public.comments for select to authenticated
using (exists (select 1 from public.posts p where p.id = post_id and p.approved = true));

drop policy if exists "comments_create" on public.comments;
create policy "comments_create" on public.comments for insert to authenticated
with check (author_id = auth.uid());

drop policy if exists "comments_manage" on public.comments;
create policy "comments_manage" on public.comments for all to authenticated
using (public.is_staff()) with check (public.is_staff());

drop policy if exists "announcements_read" on public.announcements;
create policy "announcements_read" on public.announcements for select to authenticated
using (active = true);

drop policy if exists "announcements_manage" on public.announcements;
create policy "announcements_manage" on public.announcements for all to authenticated
using (public.is_staff()) with check (public.is_staff());

-- Las ocho aulas
insert into public.classrooms (name, slug, description, sort_order, color)
values
  ('Compartida','compartida','Espacio general para todas las integrantes.',1,'#7a1842'),
  ('Clientas','clientas','Atención, servicio y desarrollo de clientas.',2,'#a34d6f'),
  ('Mi Espacio de Belleza','belleza','Asesorías, maquillaje y cuidado de la piel.',3,'#b76b87'),
  ('Mi Negocio de Ventas','ventas','Técnicas comerciales y ventas.',4,'#8e2e55'),
  ('Mi Negocio en Crecimiento','crecimiento','Planeación y crecimiento sostenible.',5,'#6d183d'),
  ('DIQ','diq','Desarrollo para futuras directoras independientes.',6,'#a77b4b'),
  ('Directora','directora','Liderazgo y administración de unidad.',7,'#7b5b35'),
  ('Directora Senior','directora-senior','Liderazgo estratégico avanzado.',8,'#5d4937')
on conflict (slug) do update set
  name = excluded.name,
  description = excluded.description,
  sort_order = excluded.sort_order,
  color = excluded.color;

-- Archivos privados
insert into storage.buckets (id, name, public)
values ('school-files','school-files',false)
on conflict (id) do update set public = false;

drop policy if exists "school_files_staff_manage" on storage.objects;
create policy "school_files_staff_manage" on storage.objects for all to authenticated
using (bucket_id = 'school-files' and public.is_staff())
with check (bucket_id = 'school-files' and public.is_staff());

drop policy if exists "school_files_classroom_read" on storage.objects;
create policy "school_files_classroom_read" on storage.objects for select to authenticated
using (
  bucket_id = 'school-files'
  and exists (
    select 1 from public.classroom_access ca
    join public.classrooms c on c.id = ca.classroom_id
    where ca.user_id = auth.uid()
      and (storage.foldername(name))[1] = ca.classroom_id::text
  )
);
