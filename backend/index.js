require('dotenv').config(); // 👈 Sabse upar ye line hona zaroori hai
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();

// Middlewares
app.use(express.json());
app.use(cors());
const db_url = process.env.MONGO_URI; 

// Environment-configured values with safe fallbacks
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret';

mongoose.connect(db_url)
  .then(() => console.log("MongoDB Connected Successfully"))
  .catch(err => {
    console.error("Connection Error:", err.message);
  });

// --- PART A: STUDENT SCHEMA (Defined in index.js) --- [cite: 11]
const studentSchema = new mongoose.Schema({
  name: { type: String, required: true }, // [cite: 12]
  email: { type: String, required: true, unique: true }, // [cite: 13, 52]
  password: { type: String, required: true }, // [cite: 14]
  course: { type: String, required: true } // [cite: 16]
});

const Student = mongoose.model('Student', studentSchema);

// --- PART C: AUTHENTICATION MIDDLEWARE --- 
const verifyToken = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized access" }); // [cite: 54]

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.studentId = decoded.id;
    next();
  } catch (err) {
    res.status(401).json({ message: "Invalid or expired token" });
  }
};

// --- PART A: REST APIs --- [cite: 18]

// 1. POST/api/register -> Register a new student [cite: 19]
app.post('/api/register', async (req, res) => {
  try {
    const { name, email, password, course } = req.body;
    
    // Check for duplicate email [cite: 52]
    const existingStudent = await Student.findOne({ email });
    if (existingStudent) return res.status(400).json({ message: "Duplicate email registration" });

    // Hash password [cite: 26]
    const hashedPassword = await bcrypt.hash(password, 10);
    
    const newStudent = new Student({ name, email, password: hashedPassword, course });
    await newStudent.save();
    res.status(201).json({ message: "Student Registered Successfully" });
  } catch (err) {
    res.status(500).json({ message: "Server Error during registration" });
  }
});

// 2. POST/api/login -> Authenticate and return JWT [cite: 21]
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const student = await Student.findOne({ email });
    
    // Validate credentials [cite: 51]
    if (!student || !(await bcrypt.compare(password, student.password))) {
      return res.status(400).json({ message: "Invalid login credentials" });
    }

    // Generate JWT [cite: 28]
    const token = jwt.sign({ id: student._id }, JWT_SECRET, { expiresIn: '1h' });
    res.json({ token, student: { name: student.name, email: student.email, course: student.course } });
  } catch (err) {
    res.status(500).json({ message: "Server Error during login" });
  }
});

// 3. PUT/api/update-password -> Verify old and update new [cite: 23, 48]
app.put('/api/update-password', verifyToken, async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body;
    const student = await Student.findById(req.studentId);

    const isMatch = await bcrypt.compare(oldPassword, student.password);
    if (!isMatch) return res.status(400).json({ message: "Invalid old password" });

    student.password = await bcrypt.hash(newPassword, 10);
    await student.save();
    res.json({ message: "Password updated successfully" });
  } catch (err) {
    res.status(500).json({ message: "Error updating password" });
  }
});

// 4. PUT/api/update-course -> Change course [cite: 24, 48]
app.put('/api/update-course', verifyToken, async (req, res) => {
  try {
    const { course } = req.body;
    await Student.findByIdAndUpdate(req.studentId, { course });
    res.json({ message: "Course updated successfully" });
  } catch (err) {
    res.status(500).json({ message: "Error updating course" });
  }
});

app.listen(PORT, () => console.log(`Server running on port ${PORT}`));