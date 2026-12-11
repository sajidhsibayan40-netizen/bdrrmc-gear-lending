-- ==========================================
-- 1. CREATE 6 NORMALIZED TABLES (3NF)
-- ==========================================

-- Table 1: Profiles (Linked to Supabase Auth)
CREATE TABLE public.profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  full_name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
  purok_zone TEXT NOT NULL DEFAULT 'Purok 1',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Table 2: Gear Categories
CREATE TABLE public.gear_categories (
  id SERIAL PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  description TEXT
);

-- Table 3: Rescue Gear Inventory
CREATE TABLE public.rescue_gear (
  id SERIAL PRIMARY KEY,
  category_id INT NOT NULL REFERENCES public.gear_categories(id) ON DELETE RESTRICT,
  gear_name TEXT NOT NULL,
  asset_code TEXT UNIQUE NOT NULL,
  condition_status TEXT NOT NULL DEFAULT 'good' CHECK (condition_status IN ('good', 'needs_repair')),
  is_available BOOLEAN NOT NULL DEFAULT TRUE
);

-- Table 4: Borrow Requests
CREATE TABLE public.borrow_requests (
  id SERIAL PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,
  borrow_date DATE NOT NULL,
  return_date DATE NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'returned', 'rejected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (return_date >= borrow_date)
);

-- Table 5: Request Items (M:N Junction Table)
CREATE TABLE public.request_items (
  id SERIAL PRIMARY KEY,
  request_id INT NOT NULL REFERENCES public.borrow_requests(id) ON DELETE CASCADE,
  gear_id INT NOT NULL REFERENCES public.rescue_gear(id) ON DELETE RESTRICT,
  quantity INT NOT NULL DEFAULT 1 CHECK (quantity > 0),
  UNIQUE (request_id, gear_id)
);

-- Table 6: Return Inspections (1:1 with Borrow Requests)
CREATE TABLE public.return_inspections (
  id SERIAL PRIMARY KEY,
  request_id INT UNIQUE NOT NULL REFERENCES public.borrow_requests(id) ON DELETE CASCADE,
  verified_by UUID NOT NULL REFERENCES public.profiles(id) ON DELETE RESTRICT,
  returned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  remarks TEXT
);

-- ==========================================
-- 2. TRIGGER & FUNCTION (Auto-Create Profile)
-- ==========================================
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER AS $$
BEGIN
  INSERT INTO public.profiles (id, full_name, email, role, purok_zone)
  VALUES (
    NEW.id,
    COALESCE(NEW.raw_user_meta_data->>'full_name', 'Barangay Volunteer'),
    NEW.email,
    'user',
    COALESCE(NEW.raw_user_meta_data->>'purok_zone', 'Purok 1')
  );
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- ==========================================
-- 3. SQL VIEW (Powers Summary Dashboard)
-- ==========================================
CREATE OR REPLACE VIEW public.dashboard_summary AS
SELECT
  (SELECT COUNT(*) FROM public.rescue_gear) AS total_gear,
  (SELECT COUNT(*) FROM public.rescue_gear WHERE is_available = TRUE) AS available_gear,
  (SELECT COUNT(*) FROM public.borrow_requests WHERE status = 'pending') AS pending_requests,
  (SELECT COUNT(*) FROM public.borrow_requests WHERE status = 'approved') AS active_deployments;

-- ==========================================
-- 4. ENABLE ROW LEVEL SECURITY (RLS) ON ALL TABLES
-- ==========================================
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.gear_categories ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rescue_gear ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.borrow_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.request_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.return_inspections ENABLE ROW LEVEL SECURITY;

-- Helper function to check if current user is admin
CREATE OR REPLACE FUNCTION public.is_admin()
RETURNS BOOLEAN AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles WHERE id = auth.uid() AND role = 'admin'
  );
$$ LANGUAGE sql SECURITY DEFINER;

-- Profiles Policies
CREATE POLICY "Users view own profile or admin views all" ON public.profiles
  FOR SELECT USING (auth.uid() = id OR public.is_admin());
CREATE POLICY "Users update own profile" ON public.profiles
  FOR UPDATE USING (auth.uid() = id OR public.is_admin());

-- Categories & Rescue Gear Policies (Everyone logged in can view; only Admin can edit)
CREATE POLICY "Authenticated users view categories" ON public.gear_categories
  FOR SELECT TO authenticated USING (TRUE);
CREATE POLICY "Admins manage categories" ON public.gear_categories
  FOR ALL USING (public.is_admin());

CREATE POLICY "Authenticated users view rescue gear" ON public.rescue_gear
  FOR SELECT TO authenticated USING (TRUE);
CREATE POLICY "Admins manage rescue gear" ON public.rescue_gear
  FOR ALL USING (public.is_admin());

-- Borrow Requests Policies
CREATE POLICY "Users view own requests or admin views all" ON public.borrow_requests
  FOR SELECT USING (auth.uid() = user_id OR public.is_admin());
CREATE POLICY "Users create own requests" ON public.borrow_requests
  FOR INSERT WITH CHECK (auth.uid() = user_id);
CREATE POLICY "Users update own pending or admin updates all" ON public.borrow_requests
  FOR UPDATE USING ((auth.uid() = user_id AND status = 'pending') OR public.is_admin());
CREATE POLICY "Users delete own pending or admin deletes all" ON public.borrow_requests
  FOR DELETE USING ((auth.uid() = user_id AND status = 'pending') OR public.is_admin());

-- Request Items Policies
CREATE POLICY "View request items if owner or admin" ON public.request_items
  FOR SELECT USING (
    EXISTS (SELECT 1 FROM public.borrow_requests r WHERE r.id = request_id AND (r.user_id = auth.uid() OR public.is_admin()))
  );
CREATE POLICY "Insert request items for own request" ON public.request_items
  FOR INSERT WITH CHECK (
    EXISTS (SELECT 1 FROM public.borrow_requests r WHERE r.id = request_id AND r.user_id = auth.uid())
  );
CREATE POLICY "Delete request items for own pending request or admin" ON public.request_items
  FOR DELETE USING (
    EXISTS (SELECT 1 FROM public.borrow_requests r WHERE r.id = request_id AND ((r.user_id = auth.uid() AND r.status = 'pending') OR public.is_admin()))
  );

-- Return Inspections Policies
CREATE POLICY "View inspections if owner or admin" ON public.return_inspections
  FOR SELECT USING (
    EXISTS (SELECT 1 FROM public.borrow_requests r WHERE r.id = request_id AND (r.user_id = auth.uid() OR public.is_admin()))
  );
CREATE POLICY "Admins manage inspections" ON public.return_inspections
  FOR ALL USING (public.is_admin());