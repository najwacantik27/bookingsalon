import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import session from 'express-session';
import {
  addTreatment,
  createBooking,
  createUser,
  findTreatmentById,
  findUserByUsername,
  getActiveTreatments,
  getAdminStats,
  getAllBookingsWithDetails,
  getAllTreatments,
  getBookedSlotsByDate,
  getBookingsByUser,
  getCustomersWithBookingCount,
  isBcryptHash,
  isSlotBooked,
  updateBookingStatus,
  updateTreatment,
  updateUserPassword,
  verifyPassword,
} from './db.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.set('trust proxy', 1);
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

app.use(
  session({
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: 'auto',
      maxAge: 1000 * 60 * 60 * 24,
    },
  })
);

const STATUS_BADGES = {
  Menunggu: 'b-warn',
  Dikonfirmasi: 'b-info',
  Selesai: 'b-ok',
  Dibatalkan: 'b-bad',
};
const VALID_STATUSES = Object.keys(STATUS_BADGES);

function rupiah(angka) {
  const n = Math.round(Number(angka) || 0);
  return 'Rp' + n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, '.');
}

function formatDate(value) {
  const s = String(value || '').slice(0, 10);
  const parts = s.split('-');
  if (parts.length !== 3) return s;
  return `${parts[2]}-${parts[1]}-${parts[0]}`;
}

function todayISO() {
  return new Date().toISOString().slice(0, 10);
}

function assetIfExists(filename) {
  const full = path.join(__dirname, 'public', 'assets', filename);
  return fs.existsSync(full) ? `assets/${filename}` : null;
}

function loginRequired(req, res, next) {
  if (!req.session.user) {
    return res.redirect('/login.php');
  }
  return next();
}

function adminRequired(req, res, next) {
  if (!req.session.user) {
    return res.redirect('/login.php');
  }
  if (req.session.user.role !== 'admin') {
    return res.redirect('/pelanggan.php');
  }
  return next();
}

app.locals.rupiah = rupiah;
app.locals.formatDate = formatDate;
app.locals.badgeMap = STATUS_BADGES;

// Landing page
function renderIndex(req, res) {
  const treatments = getActiveTreatments('id_desc');
  const user = req.session.user || null;
  let bookUrl = 'login.php';
  if (user) {
    bookUrl = user.role === 'admin' ? 'admin.php' : 'pelanggan.php';
  }
  const kontak = { alamat: '', telepon: '', email: '' };
  res.render('index', {
    treatments,
    user,
    bookUrl,
    kontak,
    hasKontak: Boolean(kontak.alamat || kontak.telepon || kontak.email),
    heroImg: assetIfExists('hero.jpg'),
    aboutImg: assetIfExists('about.jpg'),
    year: new Date().getFullYear(),
  });
}
app.get('/', renderIndex);
app.get('/index.php', renderIndex);

// Availability API
function handleAvailability(req, res) {
  const tanggal = String(req.query.tanggal || '');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(tanggal)) {
    return res.json([]);
  }
  return res.json(getBookedSlotsByDate(tanggal));
}
app.get('/availability.php', handleAvailability);
app.get('/availability', handleAvailability);

// Login
function renderLogin(req, res) {
  if (req.session.user) {
    return res.redirect(req.session.user.role === 'admin' ? '/admin.php' : '/pelanggan.php');
  }
  return res.render('login', {
    error: '',
    username: '',
    authImg: assetIfExists('auth.jpg'),
  });
}

async function handleLogin(req, res) {
  if (req.session.user) {
    return res.redirect(req.session.user.role === 'admin' ? '/admin.php' : '/pelanggan.php');
  }

  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  let error = '';

  if (username === '' || password === '') {
    error = 'Lengkapi username dan password.';
  } else {
    const user = findUserByUsername(username);
    let ok = false;
    if (user) {
      ok = await verifyPassword(password, user.password);
      if (ok && !isBcryptHash(user.password)) {
        await updateUserPassword(user.id, password);
      }
    }

    if (ok && user) {
      return req.session.regenerate((err) => {
        if (err) {
          return res.status(500).render('login', {
            error: 'Terjadi kesalahan saat memulai sesi.',
            username,
            authImg: assetIfExists('auth.jpg'),
          });
        }
        req.session.user = {
          id: user.id,
          nama: user.nama,
          role: user.role,
        };
        return res.redirect(user.role === 'admin' ? '/admin.php' : '/pelanggan.php');
      });
    }
    error = 'Username atau password salah.';
  }

  return res.render('login', {
    error,
    username,
    authImg: assetIfExists('auth.jpg'),
  });
}

app.get(['/login', '/login.php'], renderLogin);
app.post(['/login', '/login.php'], handleLogin);

// Register
function renderRegister(req, res) {
  if (req.session.user) {
    return res.redirect('/pelanggan.php');
  }
  return res.render('register', {
    error: '',
    nama: '',
    username: '',
    hp: '',
    authImg: assetIfExists('auth.jpg'),
  });
}

async function handleRegister(req, res) {
  if (req.session.user) {
    return res.redirect('/pelanggan.php');
  }

  const nama = String(req.body.nama || '').trim();
  const username = String(req.body.username || '').trim();
  const hp = String(req.body.no_hp || '').trim();
  const pass = String(req.body.password || '');
  let error = '';

  if (nama === '' || username === '' || pass === '') {
    error = 'Lengkapi nama, username, dan password.';
  } else if (pass.length < 6) {
    error = 'Password minimal 6 karakter.';
  } else {
    try {
      const newUser = await createUser({
        nama,
        username,
        password: pass,
        no_hp: hp,
        role: 'pelanggan',
      });
      return req.session.regenerate((err) => {
        if (err) {
          return res.status(500).render('register', {
            error: 'Terjadi kesalahan saat memulai sesi.',
            nama,
            username,
            hp,
            authImg: assetIfExists('auth.jpg'),
          });
        }
        req.session.user = {
          id: newUser.id,
          nama: newUser.nama,
          role: 'pelanggan',
        };
        return res.redirect('/pelanggan.php');
      });
    } catch {
      error = 'Username sudah digunakan. Gunakan username lain.';
    }
  }

  return res.render('register', {
    error,
    nama,
    username,
    hp,
    authImg: assetIfExists('auth.jpg'),
  });
}

app.get(['/register', '/register.php'], renderRegister);
app.post(['/register', '/register.php'], handleRegister);

// Logout
function handleLogout(req, res) {
  req.session.destroy(() => {
    res.redirect('/index.php');
  });
}
app.get(['/logout', '/logout.php'], handleLogout);

// Customer dashboard & booking
function renderPelanggan(req, res, { msg = '', err = '', old = {} } = {}) {
  if (req.session.user.role !== 'pelanggan') {
    return res.redirect('/admin.php');
  }
  const uid = req.session.user.id;
  const treatments = getActiveTreatments('nama');
  const myBookings = getBookingsByUser(uid);
  const cTotal = myBookings.length;
  const cWait = myBookings.filter((b) => b.status === 'Menunggu').length;
  const cDone = myBookings.filter((b) => b.status === 'Selesai').length;
  const nama = req.session.user.nama;
  const initial = String(nama || '?').charAt(0).toUpperCase();

  return res.render('pelanggan', {
    treatments,
    myBookings,
    cTotal,
    cWait,
    cDone,
    nama,
    initial,
    msg,
    err,
    today: todayISO(),
    oldT: err ? parseInt(old.treatment_id, 10) || 0 : 0,
    oldTgl: err ? String(old.tanggal || '') : '',
    oldJam: err ? String(old.jam || '') : '',
    oldCat: err ? String(old.catatan || '').trim() : '',
  });
}

app.get(['/pelanggan', '/pelanggan.php'], loginRequired, (req, res) => {
  return renderPelanggan(req, res);
});

app.post(['/pelanggan', '/pelanggan.php'], loginRequired, (req, res) => {
  if (req.session.user.role !== 'pelanggan') {
    return res.redirect('/admin.php');
  }

  let msg = '';
  let err = '';

  if (req.body.booking !== undefined) {
    const tid = parseInt(req.body.treatment_id, 10) || 0;
    const tanggal = String(req.body.tanggal || '');
    const jam = String(req.body.jam || '');
    const catatan = String(req.body.catatan || '').trim();
    const today = todayISO();

    if (!/^\d{4}-\d{2}-\d{2}$/.test(tanggal) || tanggal < today) {
      err = 'Tanggal booking tidak boleh sudah lewat.';
    } else if (!/^(09|10|11|12|13|14|15|16):00$/.test(jam)) {
      err = 'Pilih jam operasional yang tersedia.';
    } else if (isSlotBooked(tanggal, jam)) {
      err = 'Jam tersebut sudah dipesan. Silakan pilih jam lain.';
    } else {
      const treatment = findTreatmentById(tid);
      if (!treatment || Number(treatment.aktif) !== 1) {
        err = 'Treatment tidak ditemukan.';
      } else {
        createBooking({
          user_id: req.session.user.id,
          treatment_id: tid,
          tanggal,
          jam,
          catatan,
        });
        msg = 'Booking berhasil dikirim. Status awal: Menunggu konfirmasi admin.';
      }
    }
  }

  return renderPelanggan(req, res, { msg, err, old: req.body });
});

// Admin panel
const ADMIN_TITLES = {
  dashboard: ['Dashboard', 'Ringkasan aktivitas salon hari ini.'],
  bookings: ['Data Booking', 'Kelola seluruh booking pelanggan.'],
  treatments: ['Kelola Treatment', 'Tambah dan ubah layanan salon.'],
  customers: ['Data Pelanggan', 'Daftar pelanggan yang terdaftar.'],
};

const ADMIN_MENU = [
  { key: 'dashboard', href: 'admin.php', icon: 'fa-gauge-high', label: 'Dashboard' },
  { key: 'bookings', href: 'admin.php?tab=bookings', icon: 'fa-calendar-check', label: 'Data Booking' },
  { key: 'treatments', href: 'admin.php?tab=treatments', icon: 'fa-spa', label: 'Kelola Treatment' },
  { key: 'customers', href: 'admin.php?tab=customers', icon: 'fa-users', label: 'Data Pelanggan' },
];

function renderAdmin(req, res, { msg = '', err = '' } = {}) {
  const requestedTab = String(req.query.tab || 'dashboard');
  const tab = Object.prototype.hasOwnProperty.call(ADMIN_TITLES, requestedTab)
    ? requestedTab
    : 'dashboard';

  const stats = getAdminStats();
  const bookings = getAllBookingsWithDetails();
  const treatments = getAllTreatments();
  const editId = req.query.edit ? parseInt(req.query.edit, 10) : null;
  const edit = editId ? findTreatmentById(editId) : null;
  const customersList = tab === 'customers' ? getCustomersWithBookingCount() : [];

  const adminName = req.session.user.nama || 'Admin';
  const initial = String(adminName).charAt(0).toUpperCase();

  return res.render('admin', {
    tab,
    titles: ADMIN_TITLES,
    menu: ADMIN_MENU,
    stats,
    bookings,
    displayedBookings: tab === 'dashboard' ? bookings.slice(0, 8) : bookings,
    treatments,
    edit,
    customersList,
    statuses: VALID_STATUSES,
    adminName,
    initial,
    msg,
    err,
  });
}

app.get(['/admin', '/admin.php'], adminRequired, (req, res) => {
  return renderAdmin(req, res);
});

app.post(['/admin', '/admin.php'], adminRequired, (req, res) => {
  let msg = '';
  let err = '';

  if (req.body.add_treatment !== undefined) {
    const nama = String(req.body.nama || '').trim();
    const deskripsi = String(req.body.deskripsi || '').trim();
    const durasi = Math.max(1, parseInt(req.body.durasi, 10) || 60);
    const harga = Math.max(0, Number(req.body.harga) || 0);
    if (!nama) {
      err = 'Nama treatment wajib diisi.';
    } else {
      addTreatment({ nama, deskripsi, durasi, harga });
      msg = 'Treatment berhasil ditambahkan.';
    }
  } else if (req.body.update_treatment !== undefined) {
    const id = parseInt(req.body.id, 10);
    const nama = String(req.body.nama || '').trim();
    const deskripsi = String(req.body.deskripsi || '').trim();
    const durasi = Math.max(1, parseInt(req.body.durasi, 10) || 60);
    const harga = Math.max(0, Number(req.body.harga) || 0);
    const aktif = parseInt(req.body.aktif, 10) ? 1 : 0;
    if (!updateTreatment({ id, nama, deskripsi, durasi, harga, aktif })) {
      err = 'Treatment tidak ditemukan.';
    } else {
      msg = 'Data treatment berhasil diperbarui.';
    }
  } else if (req.body.update_booking !== undefined) {
    const id = parseInt(req.body.id, 10);
    const status = String(req.body.status || '');
    if (!VALID_STATUSES.includes(status)) {
      err = 'Status booking tidak valid.';
    } else if (!updateBookingStatus(id, status)) {
      err = 'Booking tidak ditemukan.';
    } else {
      msg = 'Status booking berhasil diperbarui.';
    }
  }

  return renderAdmin(req, res, { msg, err });
});

app.listen(PORT, HOST, () => {
  console.log(`Najwa Beauty Salon listening on http://${HOST}:${PORT}`);
});
