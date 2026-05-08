// ============================================================
// RANGOLI BANQUET — COMPLETE BACKEND
// Stack: Node.js + Express + Supabase
// File: backend/server.js  (MAIN ENTRY POINT)
// ============================================================

const express = require('express');
const cors = require('cors');
const multer = require('multer');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { createClient } = require('@supabase/supabase-js');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;

// ─── SUPABASE CLIENT ────────────────────────────────────────
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// ─── MIDDLEWARE ──────────────────────────────────────────────
app.use(cors({ origin: process.env.FRONTEND_URL || '*' }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Multer for image uploads (memory storage → Supabase Storage)
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024 } });

// ─── AUTH MIDDLEWARE ─────────────────────────────────────────
const authMiddleware = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.admin = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
};

// ============================================================
// ─── ADMIN AUTH ROUTES ───────────────────────────────────────
// ============================================================

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const { data: admin } = await supabase
      .from('admin_users')
      .select('*')
      .eq('email', email)
      .single();

    if (!admin) return res.status(401).json({ error: 'Invalid credentials' });

    const valid = await bcrypt.compare(password, admin.password_hash);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: admin.id, email: admin.email }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, admin: { email: admin.email, name: admin.name } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/auth/change-password
app.post('/api/auth/change-password', authMiddleware, async (req, res) => {
  const { newPassword } = req.body;
  const hash = await bcrypt.hash(newPassword, 10);
  await supabase.from('admin_users').update({ password_hash: hash }).eq('id', req.admin.id);
  res.json({ success: true });
});

// ============================================================
// ─── SETTINGS (CMS — All editable content) ──────────────────
// ============================================================

// GET /api/settings — PUBLIC (frontend fetches this)
app.get('/api/settings', async (req, res) => {
  try {
    const { data } = await supabase.from('settings').select('key, value');
    const settings = {};
    data.forEach(row => { settings[row.key] = row.value; });
    res.json(settings);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// PUT /api/settings — ADMIN ONLY
app.put('/api/settings', authMiddleware, async (req, res) => {
  try {
    const updates = req.body; // { key: value, key2: value2 }
    for (const [key, value] of Object.entries(updates)) {
      await supabase.from('settings').upsert({ key, value }, { onConflict: 'key' });
    }
    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ============================================================
// ─── IMAGE UPLOAD ────────────────────────────────────────────
// ============================================================

// POST /api/upload — ADMIN ONLY
app.post('/api/upload', authMiddleware, upload.single('file'), async (req, res) => {
  try {
    const { bucket = 'media', folder = 'general' } = req.body;
    const file = req.file;
    const filename = `${folder}/${Date.now()}-${file.originalname.replace(/\s/g, '-')}`;

    const { data, error } = await supabase.storage
      .from(bucket)
      .upload(filename, file.buffer, { contentType: file.mimetype, upsert: true });

    if (error) throw error;

    const { data: urlData } = supabase.storage.from(bucket).getPublicUrl(filename);
    res.json({ url: urlData.publicUrl, path: filename });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// DELETE /api/upload — ADMIN ONLY
app.delete('/api/upload', authMiddleware, async (req, res) => {
  try {
    const { path, bucket = 'media' } = req.body;
    await supabase.storage.from(bucket).remove([path]);
    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ============================================================
// ─── GALLERY ─────────────────────────────────────────────────
// ============================================================

app.get('/api/gallery', async (req, res) => {
  const { category } = req.query;
  let query = supabase.from('gallery').select('*').order('created_at', { ascending: false });
  if (category && category !== 'all') query = query.eq('category', category);
  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post('/api/gallery', authMiddleware, upload.single('image'), async (req, res) => {
  try {
    const { title, category, alt } = req.body;
    let imageUrl = req.body.imageUrl;

    if (req.file) {
      const filename = `gallery/${Date.now()}-${req.file.originalname.replace(/\s/g, '-')}`;
      const { error: upErr } = await supabase.storage.from('media').upload(filename, req.file.buffer, { contentType: req.file.mimetype });
      if (upErr) throw upErr;
      const { data: urlData } = supabase.storage.from('media').getPublicUrl(filename);
      imageUrl = urlData.publicUrl;
    }

    const { data, error } = await supabase.from('gallery').insert([{ title, category, image_url: imageUrl, alt }]).select();
    if (error) throw error;
    res.json(data[0]);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.delete('/api/gallery/:id', authMiddleware, async (req, res) => {
  const { error } = await supabase.from('gallery').delete().eq('id', req.params.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ success: true });
});

// ============================================================
// ─── FACILITIES ──────────────────────────────────────────────
// ============================================================

app.get('/api/facilities', async (req, res) => {
  const { data, error } = await supabase.from('facilities').select('*').order('order_index');
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post('/api/facilities', authMiddleware, upload.single('image'), async (req, res) => {
  try {
    const { name, description, icon, tag } = req.body;
    let imageUrl = req.body.imageUrl || '';

    if (req.file) {
      const filename = `facilities/${Date.now()}-${req.file.originalname.replace(/\s/g, '-')}`;
      await supabase.storage.from('media').upload(filename, req.file.buffer, { contentType: req.file.mimetype });
      const { data: u } = supabase.storage.from('media').getPublicUrl(filename);
      imageUrl = u.publicUrl;
    }

    const { data, error } = await supabase.from('facilities').insert([{ name, description, icon, tag, image_url: imageUrl }]).select();
    if (error) throw error;
    res.json(data[0]);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.put('/api/facilities/:id', authMiddleware, async (req, res) => {
  const { name, description, icon, tag, image_url } = req.body;
  const { data, error } = await supabase.from('facilities').update({ name, description, icon, tag, image_url }).eq('id', req.params.id).select();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data[0]);
});

app.delete('/api/facilities/:id', authMiddleware, async (req, res) => {
  const { error } = await supabase.from('facilities').delete().eq('id', req.params.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ success: true });
});

// ============================================================
// ─── TESTIMONIALS ────────────────────────────────────────────
// ============================================================

app.get('/api/testimonials', async (req, res) => {
  const { data, error } = await supabase.from('testimonials').select('*').order('created_at', { ascending: false });
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post('/api/testimonials', authMiddleware, upload.single('avatar'), async (req, res) => {
  try {
    const { name, event_type, rating, review } = req.body;
    let avatarUrl = req.body.avatarUrl || '';

    if (req.file) {
      const filename = `avatars/${Date.now()}-${req.file.originalname.replace(/\s/g, '-')}`;
      await supabase.storage.from('media').upload(filename, req.file.buffer, { contentType: req.file.mimetype });
      const { data: u } = supabase.storage.from('media').getPublicUrl(filename);
      avatarUrl = u.publicUrl;
    }

    const { data, error } = await supabase.from('testimonials').insert([{ name, event_type, rating: parseInt(rating), review, avatar_url: avatarUrl }]).select();
    if (error) throw error;
    res.json(data[0]);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.put('/api/testimonials/:id', authMiddleware, async (req, res) => {
  const { name, event_type, rating, review, avatar_url } = req.body;
  const { data, error } = await supabase.from('testimonials').update({ name, event_type, rating, review, avatar_url }).eq('id', req.params.id).select();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data[0]);
});

app.delete('/api/testimonials/:id', authMiddleware, async (req, res) => {
  const { error } = await supabase.from('testimonials').delete().eq('id', req.params.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ success: true });
});

// ============================================================
// ─── BLOG ────────────────────────────────────────────────────
// ============================================================

app.get('/api/blogs', async (req, res) => {
  const { data, error } = await supabase.from('blogs').select('*').order('created_at', { ascending: false });
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.get('/api/blogs/:slug', async (req, res) => {
  const { data, error } = await supabase.from('blogs').select('*').eq('slug', req.params.slug).single();
  if (error) return res.status(404).json({ error: 'Blog not found' });
  res.json(data);
});

app.post('/api/blogs', authMiddleware, upload.single('featured_image'), async (req, res) => {
  try {
    const { title, content, excerpt, meta_title, meta_desc, tags } = req.body;
    const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');
    let imageUrl = req.body.imageUrl || '';

    if (req.file) {
      const filename = `blogs/${Date.now()}-${req.file.originalname.replace(/\s/g, '-')}`;
      await supabase.storage.from('media').upload(filename, req.file.buffer, { contentType: req.file.mimetype });
      const { data: u } = supabase.storage.from('media').getPublicUrl(filename);
      imageUrl = u.publicUrl;
    }

    const { data, error } = await supabase.from('blogs').insert([{ title, slug, content, excerpt, meta_title, meta_desc, tags, featured_image: imageUrl }]).select();
    if (error) throw error;
    res.json(data[0]);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.put('/api/blogs/:id', authMiddleware, async (req, res) => {
  const { title, content, excerpt, meta_title, meta_desc, tags, featured_image } = req.body;
  const { data, error } = await supabase.from('blogs').update({ title, content, excerpt, meta_title, meta_desc, tags, featured_image }).eq('id', req.params.id).select();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data[0]);
});

app.delete('/api/blogs/:id', authMiddleware, async (req, res) => {
  const { error } = await supabase.from('blogs').delete().eq('id', req.params.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ success: true });
});

// ============================================================
// ─── AVAILABILITY CALENDAR ───────────────────────────────────
// ============================================================

// GET all bookings (public — for calendar display)
app.get('/api/availability', async (req, res) => {
  const { month, year } = req.query;
  let query = supabase.from('availability').select('date, status, event_note');
  if (month && year) {
    const start = `${year}-${String(month).padStart(2,'0')}-01`;
    const end = `${year}-${String(month).padStart(2,'0')}-31`;
    query = query.gte('date', start).lte('date', end);
  }
  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

// POST — Admin marks a date
app.post('/api/availability', authMiddleware, async (req, res) => {
  const { date, status, event_note } = req.body;
  // status: 'booked' | 'unavailable' | 'limited'
  const { data, error } = await supabase.from('availability').upsert([{ date, status, event_note }], { onConflict: 'date' }).select();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data[0]);
});

// DELETE — Admin removes a date booking
app.delete('/api/availability/:date', authMiddleware, async (req, res) => {
  const { error } = await supabase.from('availability').delete().eq('date', req.params.date);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ success: true });
});

// ============================================================
// ─── INQUIRIES ───────────────────────────────────────────────
// ============================================================

// POST /api/inquiry — from contact form
app.post('/api/inquiry', async (req, res) => {
  try {
    const { name, phone, email, event_type, event_date, guests, message } = req.body;
    const { data, error } = await supabase.from('inquiries').insert([{
      name, phone, email, event_type, event_date, guests, message, status: 'new'
    }]).select();
    if (error) throw error;
    res.json({ success: true, id: data[0].id });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// GET all inquiries — admin
app.get('/api/inquiries', authMiddleware, async (req, res) => {
  const { data, error } = await supabase.from('inquiries').select('*').order('created_at', { ascending: false });
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

// PUT inquiry status
app.put('/api/inquiries/:id', authMiddleware, async (req, res) => {
  const { status } = req.body;
  const { data, error } = await supabase.from('inquiries').update({ status }).eq('id', req.params.id).select();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data[0]);
});

// ============================================================
// ─── EVENTS ──────────────────────────────────────────────────
// ============================================================

app.get('/api/events', async (req, res) => {
  const { data, error } = await supabase.from('events').select('*').order('order_index');
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post('/api/events', authMiddleware, upload.single('image'), async (req, res) => {
  try {
    const { name, description, emoji } = req.body;
    let imageUrl = req.body.imageUrl || '';
    if (req.file) {
      const filename = `events/${Date.now()}-${req.file.originalname.replace(/\s/g, '-')}`;
      await supabase.storage.from('media').upload(filename, req.file.buffer, { contentType: req.file.mimetype });
      const { data: u } = supabase.storage.from('media').getPublicUrl(filename);
      imageUrl = u.publicUrl;
    }
    const { data, error } = await supabase.from('events').insert([{ name, description, emoji, image_url: imageUrl }]).select();
    if (error) throw error;
    res.json(data[0]);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.put('/api/events/:id', authMiddleware, async (req, res) => {
  const { name, description, emoji, image_url } = req.body;
  const { data, error } = await supabase.from('events').update({ name, description, emoji, image_url }).eq('id', req.params.id).select();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data[0]);
});

app.delete('/api/events/:id', authMiddleware, async (req, res) => {
  const { error } = await supabase.from('events').delete().eq('id', req.params.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ success: true });
});

// ============================================================
// ─── HIGHLIGHTS ──────────────────────────────────────────────
// ============================================================

app.get('/api/highlights', async (req, res) => {
  const { data, error } = await supabase.from('highlights').select('*').order('order_index');
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post('/api/highlights', authMiddleware, async (req, res) => {
  const { name, description, icon } = req.body;
  const { data, error } = await supabase.from('highlights').insert([{ name, description, icon }]).select();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data[0]);
});

app.put('/api/highlights/:id', authMiddleware, async (req, res) => {
  const { name, description, icon } = req.body;
  const { data, error } = await supabase.from('highlights').update({ name, description, icon }).eq('id', req.params.id).select();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data[0]);
});

app.delete('/api/highlights/:id', authMiddleware, async (req, res) => {
  const { error } = await supabase.from('highlights').delete().eq('id', req.params.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ success: true });
});

// ============================================================
// ─── DASHBOARD STATS ─────────────────────────────────────────
// ============================================================

app.get('/api/dashboard/stats', authMiddleware, async (req, res) => {
  try {
    const [inquiries, gallery, blogs, bookings] = await Promise.all([
      supabase.from('inquiries').select('id, status', { count: 'exact' }),
      supabase.from('gallery').select('id', { count: 'exact' }),
      supabase.from('blogs').select('id', { count: 'exact' }),
      supabase.from('availability').select('date').eq('status', 'booked')
    ]);
    res.json({
      totalInquiries: inquiries.count,
      newInquiries: inquiries.data?.filter(i => i.status === 'new').length,
      galleryCount: gallery.count,
      blogCount: blogs.count,
      bookedDates: bookings.data?.length
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ============================================================
// ─── HEALTH CHECK ────────────────────────────────────────────
// ============================================================
app.get('/api/health', (req, res) => res.json({ status: 'ok', message: 'Rangoli Banquet API Running ✓' }));

// ─── START SERVER ────────────────────────────────────────────
app.listen(PORT, () => console.log(`✅ Rangoli Banquet API running on port ${PORT}`));
