import bcrypt from 'bcryptjs';

// In-memory store seeded with data from salon_booking.sql.
// Data resets on server restart (connect a database for persistence).
const users = [
  {
    id: 1,
    nama: 'Administrator Salon',
    username: 'admin',
    password: '$2y$12$9eIsIxtUQ1NUzGeYS3sNvu0W85qNMY1jCV/ifwLBO7Zm0j3VD29fO',
    no_hp: '081234567890',
    role: 'admin',
    dibuat_pada: '2026-12-01 13:53:58',
  },
  {
    id: 2,
    nama: 'Najwaaning Pamukti',
    username: 'aning',
    password: '$2y$10$jVI815qN/NwC7EQvo.n3qeznJTVDFvoelMpruX.281ppJMzGUDw8S',
    no_hp: '081542778164',
    role: 'pelanggan',
    dibuat_pada: '2026-12-01 14:14:34',
  },
  {
    id: 3,
    nama: 'nada',
    username: 'nada',
    password: '$2y$10$tCDHPFZFDTBgVt8UCm4yzejNpoExw4wxZk5uTuMaTzkj91msc6OVq',
    no_hp: '081542778164',
    role: 'pelanggan',
    dibuat_pada: '2026-12-12 14:10:43',
  },
];

const treatments = [
  {
    id: 1,
    nama: 'Creambath',
    deskripsi: 'Perawatan rambut dengan krim pilihan dan pijatan ringan.',
    durasi: 60,
    harga: 75000,
    aktif: 1,
  },
  {
    id: 2,
    nama: 'Hair Spa',
    deskripsi: 'Perawatan rambut untuk membantu menjaga kelembapan rambut.',
    durasi: 75,
    harga: 100000,
    aktif: 1,
  },
  {
    id: 3,
    nama: 'Potong Rambut',
    deskripsi: 'Potong rambut sesuai model pilihan pelanggan.',
    durasi: 45,
    harga: 50000,
    aktif: 1,
  },
  {
    id: 4,
    nama: 'Manicure',
    deskripsi: 'Perawatan dan merapikan kuku tangan.',
    durasi: 45,
    harga: 60000,
    aktif: 1,
  },
  {
    id: 5,
    nama: 'Pedicure',
    deskripsi: 'Perawatan dan merapikan kuku kaki.',
    durasi: 60,
    harga: 70000,
    aktif: 1,
  },
  {
    id: 6,
    nama: 'Facial',
    deskripsi: 'Perawatan wajah dasar sesuai kebutuhan kulit.',
    durasi: 60,
    harga: 85000,
    aktif: 1,
  },
  {
    id: 7,
    nama: 'Hair Coloring',
    deskripsi: 'Pewarnaan rambut. Harga dapat disesuaikan dengan panjang rambut.',
    durasi: 120,
    harga: 200000,
    aktif: 1,
  },
];

const bookings = [
  {
    id: 1,
    user_id: 2,
    treatment_id: 6,
    tanggal: '2026-12-01',
    jam: '10:00:00',
    catatan: '',
    status: 'Selesai',
    dibuat_pada: '2026-12-01 14:15:04',
  },
  {
    id: 2,
    user_id: 3,
    treatment_id: 1,
    tanggal: '2026-12-14',
    jam: '10:00:00',
    catatan: '',
    status: 'Selesai',
    dibuat_pada: '2026-12-12 14:11:17',
  },
  {
    id: 3,
    user_id: 2,
    treatment_id: 2,
    tanggal: '2026-12-12',
    jam: '16:00:00',
    catatan: '',
    status: 'Selesai',
    dibuat_pada: '2026-12-12 14:16:22',
  },
  {
    id: 4,
    user_id: 2,
    treatment_id: 7,
    tanggal: '2026-12-23',
    jam: '13:00:00',
    catatan: 'warna pinky',
    status: 'Dikonfirmasi',
    dibuat_pada: '2026-12-14 10:03:35',
  },
];

let nextUserId = 4;
let nextTreatmentId = 8;
let nextBookingId = 5;

function nowTimestamp() {
  return new Date().toISOString().slice(0, 19).replace('T', ' ');
}

function normalizeBcryptHash(hash) {
  // PHP password_hash() produces $2y$, while bcryptjs expects $2a$ or $2b$
  return hash.replace(/^\$2y\$/, '$2a$');
}

export function isBcryptHash(value) {
  return /^\$2[aby]\$\d{2}\$.{53}$/.test(String(value || ''));
}

export async function verifyPassword(plain, stored) {
  const s = String(stored || '');
  if (isBcryptHash(s)) {
    return bcrypt.compare(String(plain), normalizeBcryptHash(s));
  }
  return String(plain) === s;
}

export async function hashPassword(plain) {
  return bcrypt.hash(String(plain), 10);
}

export function findUserByUsername(username) {
  return users.find((u) => u.username === username) || null;
}

export async function updateUserPassword(userId, plainPassword) {
  const user = users.find((u) => u.id === Number(userId));
  if (user) {
    user.password = await hashPassword(plainPassword);
  }
}

export async function createUser({ nama, username, password, no_hp, role = 'pelanggan' }) {
  if (users.some((u) => u.username === username)) {
    const err = new Error('DUPLICATE_USERNAME');
    err.code = 'DUPLICATE_USERNAME';
    throw err;
  }
  const hashed = await hashPassword(password);
  const newUser = {
    id: nextUserId++,
    nama,
    username,
    password: hashed,
    no_hp: no_hp || '',
    role,
    dibuat_pada: nowTimestamp(),
  };
  users.push(newUser);
  return newUser;
}

export function getActiveTreatments(sortBy = 'id_desc') {
  const list = treatments.filter((t) => Number(t.aktif) === 1);
  if (sortBy === 'nama') {
    return [...list].sort((a, b) => a.nama.localeCompare(b.nama, 'id'));
  }
  return [...list].sort((a, b) => b.id - a.id);
}

export function getAllTreatments() {
  return [...treatments].sort((a, b) => b.id - a.id);
}

export function findTreatmentById(id) {
  return treatments.find((t) => t.id === Number(id)) || null;
}

export function addTreatment({ nama, deskripsi, durasi, harga }) {
  const t = {
    id: nextTreatmentId++,
    nama,
    deskripsi: deskripsi || '',
    durasi: Math.max(1, parseInt(durasi, 10) || 60),
    harga: Math.max(0, Number(harga) || 0),
    aktif: 1,
  };
  treatments.push(t);
  return t;
}

export function updateTreatment({ id, nama, deskripsi, durasi, harga, aktif }) {
  const t = findTreatmentById(id);
  if (!t) return null;
  t.nama = nama;
  t.deskripsi = deskripsi || '';
  t.durasi = Math.max(1, parseInt(durasi, 10) || 60);
  t.harga = Math.max(0, Number(harga) || 0);
  t.aktif = Number(aktif) ? 1 : 0;
  return t;
}

export function getBookedSlotsByDate(tanggal) {
  return bookings
    .filter(
      (b) =>
        b.tanggal === tanggal &&
        (b.status === 'Menunggu' || b.status === 'Dikonfirmasi')
    )
    .map((b) => String(b.jam).slice(0, 5));
}

export function isSlotBooked(tanggal, jamHHMM) {
  return bookings.some(
    (b) =>
      b.tanggal === tanggal &&
      String(b.jam).slice(0, 5) === jamHHMM &&
      (b.status === 'Menunggu' || b.status === 'Dikonfirmasi')
  );
}

export function createBooking({ user_id, treatment_id, tanggal, jam, catatan }) {
  const normalizedJam = jam.length === 5 ? `${jam}:00` : jam;
  const booking = {
    id: nextBookingId++,
    user_id: Number(user_id),
    treatment_id: Number(treatment_id),
    tanggal,
    jam: normalizedJam,
    catatan: catatan || '',
    status: 'Menunggu',
    dibuat_pada: nowTimestamp(),
  };
  bookings.push(booking);
  return booking;
}

export function getBookingsByUser(userId) {
  return bookings
    .filter((b) => b.user_id === Number(userId))
    .map((b) => {
      const t = findTreatmentById(b.treatment_id);
      return {
        ...b,
        treatment: t ? t.nama : '-',
        harga: t ? t.harga : 0,
      };
    })
    .sort((a, b) => {
      if (b.tanggal !== a.tanggal) return b.tanggal.localeCompare(a.tanggal);
      return String(b.jam).localeCompare(String(a.jam));
    });
}

export function getAllBookingsWithDetails() {
  return bookings
    .map((b) => {
      const u = users.find((x) => x.id === b.user_id);
      const t = findTreatmentById(b.treatment_id);
      return {
        ...b,
        pelanggan: u ? u.nama : '-',
        no_hp: u ? u.no_hp : '',
        treatment: t ? t.nama : '-',
        harga: t ? t.harga : 0,
      };
    })
    .sort((a, b) => {
      if (b.tanggal !== a.tanggal) return b.tanggal.localeCompare(a.tanggal);
      return String(b.jam).localeCompare(String(a.jam));
    });
}

export function updateBookingStatus(id, status) {
  const b = bookings.find((x) => x.id === Number(id));
  if (!b) return null;
  b.status = status;
  return b;
}

export function getCustomersWithBookingCount() {
  return users
    .filter((u) => u.role === 'pelanggan')
    .map((u) => ({
      ...u,
      jumlah_booking: bookings.filter((b) => b.user_id === u.id).length,
    }))
    .sort((a, b) => a.nama.localeCompare(b.nama, 'id'));
}

export function getAdminStats() {
  return {
    total: bookings.length,
    pending: bookings.filter((b) => b.status === 'Menunggu').length,
    customers: users.filter((u) => u.role === 'pelanggan').length,
    activeTreat: treatments.filter((t) => Number(t.aktif) === 1).length,
  };
}
