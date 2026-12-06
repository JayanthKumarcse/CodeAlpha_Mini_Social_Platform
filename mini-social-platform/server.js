require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const userSchema = new mongoose.Schema({
  username: { type: String, unique: true, required: true, trim: true },
  email: { type: String, unique: true, required: true, lowercase: true, trim: true },
  password: { type: String, required: true },
  bio: { type: String, default: '' },
  followers: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  following: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }]
}, { timestamps: true });

const postSchema = new mongoose.Schema({
  author: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  content: { type: String, required: true, maxlength: 1000 },
  likes: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  comments: [{
    author: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    text: { type: String, required: true, maxlength: 500 },
    createdAt: { type: Date, default: Date.now }
  }]
}, { timestamps: true });

const User = mongoose.model('User', userSchema);
const Post = mongoose.model('Post', postSchema);
const SECRET = process.env.JWT_SECRET || 'development-secret-change-me';

function tokenFor(user) { return jwt.sign({ id: user._id }, SECRET, { expiresIn: '7d' }); }
function safeUser(user) {
  return { id: user._id, username: user.username, email: user.email, bio: user.bio,
    followers: user.followers.length, following: user.following.length };
}
async function auth(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ message: 'Please log in first.' });
    const decoded = jwt.verify(token, SECRET);
    req.user = await User.findById(decoded.id);
    if (!req.user) return res.status(401).json({ message: 'Account not found.' });
    next();
  } catch { return res.status(401).json({ message: 'Invalid or expired token.' }); }
}

app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;
    if (!username || !email || !password || password.length < 6)
      return res.status(400).json({ message: 'Username, email and password (6+ characters) are required.' });
    const hash = await bcrypt.hash(password, 10);
    const user = await User.create({ username, email, password: hash });
    res.status(201).json({ token: tokenFor(user), user: safeUser(user) });
  } catch (e) { res.status(400).json({ message: e.code === 11000 ? 'Username or email already exists.' : 'Could not register user.' }); }
});

app.post('/api/auth/login', async (req, res) => {
  const user = await User.findOne({ email: (req.body.email || '').toLowerCase() });
  if (!user || !(await bcrypt.compare(req.body.password || '', user.password)))
    return res.status(401).json({ message: 'Incorrect email or password.' });
  res.json({ token: tokenFor(user), user: safeUser(user) });
});

app.get('/api/me', auth, (req, res) => res.json(safeUser(req.user)));
app.patch('/api/me', auth, async (req, res) => {
  req.user.bio = String(req.body.bio || '').slice(0, 250);
  await req.user.save();
  res.json(safeUser(req.user));
});
app.get('/api/users/:username', async (req, res) => {
  const user = await User.findOne({ username: req.params.username });
  if (!user) return res.status(404).json({ message: 'User not found.' });
  res.json(safeUser(user));
});
app.post('/api/users/:id/follow', auth, async (req, res) => {
  if (String(req.user._id) === req.params.id) return res.status(400).json({ message: 'You cannot follow yourself.' });
  const target = await User.findById(req.params.id);
  if (!target) return res.status(404).json({ message: 'User not found.' });
  const already = req.user.following.some(id => String(id) === req.params.id);
  if (already) {
    req.user.following.pull(target._id); target.followers.pull(req.user._id);
  } else {
    req.user.following.addToSet(target._id); target.followers.addToSet(req.user._id);
  }
  await Promise.all([req.user.save(), target.save()]);
  res.json({ following: !already, user: safeUser(target) });
});

app.get('/api/posts', async (req, res) => {
  const posts = await Post.find().sort({ createdAt: -1 }).populate('author', 'username bio').populate('comments.author', 'username');
  res.json(posts);
});
app.post('/api/posts', auth, async (req, res) => {
  const content = String(req.body.content || '').trim();
  if (!content) return res.status(400).json({ message: 'Post cannot be empty.' });
  const post = await Post.create({ author: req.user._id, content });
  await post.populate('author', 'username bio');
  res.status(201).json(post);
});
app.delete('/api/posts/:id', auth, async (req, res) => {
  const post = await Post.findById(req.params.id);
  if (!post) return res.status(404).json({ message: 'Post not found.' });
  if (String(post.author) !== String(req.user._id)) return res.status(403).json({ message: 'Only the author can delete this post.' });
  await post.deleteOne(); res.json({ message: 'Post deleted.' });
});
app.post('/api/posts/:id/like', auth, async (req, res) => {
  const post = await Post.findById(req.params.id);
  if (!post) return res.status(404).json({ message: 'Post not found.' });
  const liked = post.likes.some(id => String(id) === String(req.user._id));
  if (liked) post.likes.pull(req.user._id); else post.likes.addToSet(req.user._id);
  await post.save(); res.json({ liked: !liked, likes: post.likes.length });
});
app.post('/api/posts/:id/comments', auth, async (req, res) => {
  const text = String(req.body.text || '').trim();
  if (!text) return res.status(400).json({ message: 'Comment cannot be empty.' });
  const post = await Post.findById(req.params.id);
  if (!post) return res.status(404).json({ message: 'Post not found.' });
  post.comments.push({ author: req.user._id, text });
  await post.save(); await post.populate('comments.author', 'username');
  res.status(201).json(post.comments[post.comments.length - 1]);
});

app.get('/api/health', (req, res) => res.json({ status: 'ok' }));
const PORT = process.env.PORT || 3000;
mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/mini_social')
  .then(() => app.listen(PORT, () => console.log(`Mini Social running at http://localhost:${PORT}`)))
  .catch(err => { console.error('MongoDB connection failed:', err.message); process.exit(1); });
