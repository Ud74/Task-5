// server.js
const express = require('express');
const mongoose = require('mongoose');
const mongoosePaginate = require("mongoose-paginate-v2");
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const dotenv = require('dotenv');
const cors = require('cors');

dotenv.config();
const app = express();
app.use(express.json());
app.use(cors());

const JWT_SECRET = "secure_jwt_secret_2025_xai_ecommerce";
const PORT = process.env.PORT || 3000;

// MongoDB Connection
mongoose.connect(process.env.MONGODB_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
});

// User Schema
const userSchema = new mongoose.Schema({
  fullName: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['admin', 'customer'], required: true },
});
const User = mongoose.model('User', userSchema);

// Brand Schema
const brandSchema = new mongoose.Schema(
  {
    brandName: { type: String, required: true, unique: true, trim: true },
  },
  { timestamps: true }
);
const Brand = mongoose.model("Brand", brandSchema);

// Product Schema
const productSchema = new mongoose.Schema({
  productName: { type: String, required: true },
  ownerId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true,
  },
  cost: { type: Number, required: true },
  productImages: [{ type: String }],
  description: { type: String, required: true },
  stockStatus: { type: String, required: true },
  brand: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "Brand",
    required: true,
  },
});
productSchema.plugin(mongoosePaginate);
const Product = mongoose.model('Product', productSchema);

// Middleware to verify JWT
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Access token required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: 'Invalid token' });
    req.user = user;
    next();
  });
};

// Middleware to check if user is admin
const isAdmin = (req, res, next) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ message: 'Admin access required' });
  }
  next();
};

// Register Endpoint
app.post('/auth/register', async (req, res) => {
  const { fullName, email, password, role } = req.body;

  if (!fullName || !email || !password || !role) {
    return res.status(400).json({ message: 'All fields are required' });
  }

  if (!['admin', 'customer'].includes(role)) {
    return res.status(400).json({ message: 'Invalid role' });
  }

  try {
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: 'Email already exists' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = new User({ fullName, email, password: hashedPassword, role });
    await user.save();

    res.status(201).json({ message: 'User registered successfully' });
  } catch (error) {
    res.status(500).json({ message: 'Server error', error });
  }
});

// Login Endpoint
app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ message: 'Email and password are required' });
  }

  try {
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(400).json({ message: 'Invalid credentials' });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ message: 'Invalid credentials' });
    }

    const token = jwt.sign(
      { userId: user._id, email: user.email, role: user.role },
      JWT_SECRET,
      { expiresIn: '1h' }
    );

    res.json({ token });
  } catch (error) {
    res.status(500).json({ message: 'Server error', error });
  }
});

// Get Products Endpoint
app.get('/products', async (req, res) => {
  try {
    const products = await Product.find().populate('ownerId', 'fullName');
    res.json(products);
  } catch (error) {
    res.status(500).json({ message: 'Server error', error });
  }
});

// Add Product Endpoint (Admin Only)
app.post('/products', authenticateToken, isAdmin, async (req, res) => {
  const { productName, cost, productImages, description, stockStatus } = req.body;

  if (!productName || !cost || !productImages || !description || !stockStatus) {
    return res.status(400).json({ message: 'All fields are required' });
  }

  try {
    const product = new Product({
      productName,
      ownerId: req.user.userId,
      cost,
      productImages,
      description,
      stockStatus,
    });
    await product.save();

    res.status(201).json({ message: 'Product added successfully', product });
  } catch (error) {
    res.status(500).json({ message: 'Server error', error });
  }
});

// Delete Product Endpoint (Admin Only)
app.delete('/products/:id', authenticateToken, isAdmin, async (req, res) => {
  const { id } = req.params;

  try {
    const product = await Product.findById(id);
    if (!product) {
      return res.status(404).json({ message: 'Product not found' });
    }

    await product.remove();
    res.json({ message: 'Product deleted successfully' });
  } catch (error) {
    res.status(500).json({ message: 'Server error', error });
  }
});

// GET paginated products by brand
app.get("/products/:brand/:page/:limit", async (req, res) => {
  try {
    const { brand, page, limit } = req.params;

    const options = {
      page: parseInt(page, 10) || 1,
      limit: parseInt(limit, 10) || 10,
      populate: "brand",
      sort: { createdAt: -1 }
    };

    const query = { brand };
    const products = await Product.paginate(query, options);

    res.json(products);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// POST - Add new brand
app.post("/brands", authenticateToken, isAdmin, async (req, res) => {
  try {
    const { brandName } = req.body;
    const brand = new Brand({ brandName });
    await brand.save();
    res.status(201).json({ message: "Brand created successfully", brand });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// PUT - Update brand
app.put("/brands/:id", authenticateToken, isAdmin, async (req, res) => {
  try {
    const updatedBrand = await Brand.findByIdAndUpdate(
      req.params.id,
      req.body,
      { new: true }
    );
    if (!updatedBrand)
      return res.status(404).json({ message: "Brand not found" });
    res.json({ message: "Brand updated", updatedBrand });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// GET - List all brands
app.get("/brands", async (req, res) => {
  try {
    const brands = await Brand.find().sort({ createdAt: -1 });
    res.json(brands);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// DELETE - Remove brand
app.delete("/brands/:id", authenticateToken, isAdmin, async (req, res) => {
  try {
    const deletedBrand = await Brand.findByIdAndDelete(req.params.id);
    if (!deletedBrand)
      return res.status(404).json({ message: "Brand not found" });
    res.json({ message: "Brand deleted" });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});