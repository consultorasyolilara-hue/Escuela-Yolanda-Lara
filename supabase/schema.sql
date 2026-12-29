-- Escuela Yolanda Lara: esquema inicial de Supabase
create extension if not exists pgcrypto;

create type app_role as enum ('superadmin','admin','director','student');

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  email text unique,
  avatar_url text,
  role app_role not default 'student',
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.classrooms (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  slug text unique not null,
  description text,
  color text default '#7a1842',
  sort_order integer not null default 0,
  active boolean not null default true
);

create table if not exists public.classroom_access (
  user_id uuid references public.profiles(id) on delete cascade,
  classroom_id uuid references public.classrooms(id) on delete cascade,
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
  course_id uuid references public.courses(id) on delete cascade,
  title text not null,
  sort_order integer not null default 0
);

create table if not exists public.lessons (
  id uuid primary key default gen_random_uuid(),
  module_id uuid references public.modules(id) on delete cascade,
  title text not null,
  content text,
  video_url text,
  sort_order integer not null default 0,
  published boolean not null default false
);

create table if not exists public.lesson_progress (
  user_id uuid references public.profiles(id) on delete cascade,
  lesson_id uuid references public.lessons(id) on delete cascade,
  completed boolean not null default false,
  completed_at timestamptz,
  primary key (user_id, lesson_id)
);

create table if not exists public.resources (
  id uuid primary key default gen_random_uuid(),
  classroom_id uuid references public.classrooms(id),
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
  classroom_id uuid references public.classrooms(id),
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
  classroom_id uuid references public.classrooms(id),
  title text not null,
  description text,
  starts_at timestamptz not null,
  ends_at timestamptz,
  created_by uuid references public.profiles(id),
  created_at timestamptz not null default now()
);

create table if not exists public.posts (
  id uuid primary key default gen_random_uuid(),
  author_id uuid references public.profiles(id) on delete cascade,
  classroom_id uuid references public.classrooms(id),
  content text not null,
  approved boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.comments (
  id uuid primary key default gen_random_uuid(),
  post_id uuid references public.posts(id) on delete cascade,
  author_id uuid references public.profiles(id) on delete cascade,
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
returns boolean language sql security definer set search_path = public as $$
  select exists(select 1 from profiles where id = auth.uid() and role in ('superadmin','admin','director'));
$$;

create or replace function public.has_classroom_access(cid uuid)
returns boolean language sql security definer set search_path = public as $$
  select public.is_staff() or exists (
    select 1 from classroom_access where user_id = auth.uid() and classroom_id = cid
  );
$$;

create policy "profiles own and staff view" on profiles for select using (id = auth.uid() or public.is_staff());
create policy "profiles own update" on profiles for update using (id = auth.uid() or public.is_staff());

create policy "classrooms visible to authenticated" on classrooms for select to authenticated using (active);
create policy "staff manage classrooms" on classrooms for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy "view own access" on classroom_access for select to authenticated using (user_id = auth.uid() or public.is_staff());
create policy "staff manage access" on classroom_access for all to authenticated using (public.is_staff()) with check (public.is_staff());

create policy "course access" on courses for select to authenticated using (public.has_classroom_access(classroom_id));
create policy "staff manage courses" on courses for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy "module access" on modules for select to authenticated using (exists(select 1 from courses c where c.id=course_id and public.has_classroom_access(c.classroom_id)));
create policy "staff manage modules" on modules for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy "lesson access" on lessons for select to authenticated using (exists(select 1 from modules m join courses c on c.id=m.course_id where m.id=module_id and public.has_classroom_access(c.classroom_id))); 
create policy "staff manage lessons" on lessons for all to authenticated using (public.is_staff()) with check (public.is_staff());

create policy "own progress" on lesson_progress for all to authenticated using (user_id=auth.uid()) with check (user_id=auth.uid());
create policy "resource access" on resources for select to authenticated using (public.has_classroom_access(classroom_id));
create policy "staff manage resources" on resources for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy "live access" on live_classes for select to authenticated using (public.has_classroom_access(classroom_id));
create policy "staff manage live" on live_classes for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy "event access" on events for select to authenticated using (public.has_classroom_access(classroom_id));
create policy "staff manage events" on events for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy "read posts" on posts for select to authenticated using (approved and (classroom_id is null or public.has_classroom_access(classroom_id)));
create policy "create posts" on posts for insert to authenticated with check (author_id=auth.uid());
create policy "manage posts" on posts for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy "read comments" on comments for select to authenticated using (exists(select 1 from posts p where p.id=post_id and p.approved));
create policy "create comments" on comments for insert to authenticated with check (author_id=auth.uid());
create policy "manage comments" on comments for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy "read announcements" on announcements for select to authenticated using (active);
create policy "manage announcements" on announcements for all to authenticated using (public.is_staff()) with check (public.is_staff());

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles(id,email,full_name,role)
  values (new.id,new.email,coalesce(new.raw_user_meta_data->>'full_name',''),coalesce((new.raw_user_meta_data->>'role')::app_role,'student'));
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute procedure public.handle_new_user();

insert into public.classrooms(name,slug,description,sort_order,color) values
('Compartida','compartida','Espacio general para toda la comunidad.',1,'#7a1842'),
('Clientas','clientas','Atención, servicio y desarrollo de clientas.',2,'#a34d6f'),
('Mi Espacio de Belleza','belleza','Formación para asesorías y experiencias de belleza.',3,'#b76b87'),
('Mi Negocio de Ventas','ventas','Desarrollo de habilidades comerciales.',4,'#8e2e55'),
('Mi Negocio en Crecimiento','crecimiento','Planeación y crecimiento sostenible.',5,'#6d183d'),
('DIQ','diq','Formación para futuras directoras independientes.',6,'#a77b4b'),
('Directora','directora','Capacitación especializada para directoras.',7,'#7b5b35'),
('Directora Senior','directora-senior','Formación estratégica avanzada.',8,'#5d4937')
on conflict (slug) do nothing;

insert into storage.buckets(id,name,public) values ('school-files','school-files',false)
on conflict (id) do nothing;
