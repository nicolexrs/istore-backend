//Import packages
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

//Declare variables
const server = express();
const port = 4000;
const mongodbUrl = "mongodb://localhost:27017/istore";
// Use a more secure and consistent secret
const jwtSecret =
  "97ec8a7ab2dfe6ccd262994541f7438244b9abea156560c0010bfcb1e68c23d2";

//Connect to database
mongoose
  .connect(mongodbUrl)
  .then(() => console.log("Connected to database successfully ✅"))
  .catch((error) => console.error("Error connecting to database ❌", error));

//Middlewares
server.use(cors());
server.use(express.json());

//User schema
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
});

//User model
const User = mongoose.model("User", userSchema);

//product schema
const productSchema = new mongoose.Schema({
  name: { type: String, required: true },
  price: { type: String, required: true },
  description: { type: String, required: true },
});

//product model
const Product = mongoose.model("Product", productSchema);

//API operations

//Authentication
//Register user (POST request)
server.post("/register", async (req, res) => {
  try {
    //Get user input from the request body
    const { username, email, password } = req.body;

    // Check if any of the required fields are missing
    if (!username || !email || !password) {
      return res.status(400).json({ error: "All fields are required" });
    }

    //check if username and email already exist
    const existingUsername = await User.findOne({ username });
    const existingEmail = await User.findOne({ email });

    if (existingUsername) {
      return res.status(409).json({ error: "Username or Email already exists" });
    }
    if (existingEmail) {
      return res.status(409).json({ error: "Username or Email already exists" });
    }

    //encrypt the password
    const saltRounds = 10;
    const encryptedPassword = await bcrypt.hash(password, saltRounds);

    //save the new user to database
    const user = new User({ username, email, password: encryptedPassword });
    await user.save();

    //Generate token
    const token = jwt.sign(
      { id: user._id, username: user.username },
      jwtSecret,
      { expiresIn: "1hr" }
    );

    //api response
    res.status(201).json({
      message: "Registration Successful",
      username: user.username,
      token,
    });
  } catch (error) {
    res.status(500).json({ error: "Internal Server Error" });
  }
});

//Login user (POST request)
server.post("/login", async (req, res) => {
  try {
    //Get user input from the request body
    const { username, password } = req.body;

    // Check for missing fields
    if (!username || !password) {
      return res.status(400).json({ error: "All fields are required" });
    }

    //check if user details are correct
    const user = await User.findOne({ username });
    if (!user) {
      return res.status(401).json({ error: "Invalid username or password" });
    }

    // compare user password with the hashed one
    const matchedPassword = await bcrypt.compare(password, user.password);
    if (!matchedPassword) {
      return res.status(401).json({ error: "Invalid username or password" });
    }

    //create a token
    const token = jwt.sign(
      { id: user._id, username: user.username },
      jwtSecret,
      { expiresIn: "1hr" }
    );

    //send response
    res.status(200).json({ message: "Login successful", token });
  } catch (error) {
    // Catch-all for any other errors
    res.status(500).json({ error: "Internal Server Error" });
  }
});

// Middleware to protect routes
function authMiddleware(req, res, next) {
  const token = req.header("Authorization")?.replace("Bearer ", "");
  if (!token) {
    return res.status(401).json({ error: "No token provided" });
  }

  try {
    // Use the correct variable `jwtSecret` instead of `JWT_SECRET`
    const decoded = jwt.verify(token, jwtSecret);
    req.user = decoded;
    next();
  } catch (error) {
    res.status(401).json({ error: "Invalid token" });
  }
}

server.get("/profile", authMiddleware, (req, res) => {
  res.json({ message: `Welcome, ${req.user.username}` });
});

//Product routes
//Add product
server.post("/products", authMiddleware, async (req, res) => {
  try {
    const { name, price, description } = req.body;

    // Check for missing fields
    if (!name || !price || !description) {
      return res.status(400).json({ error: "All fields are required" });
    }

    const newProduct = new Product({ name, price, description });
    await newProduct.save();
    res
      .status(201)
      .json({
        message: "Product created successfully",
        productName: newProduct.name,
      });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

//listen for connection
server.listen(port, () => {
  console.log(`server running at http://localhost:${port}`);
});