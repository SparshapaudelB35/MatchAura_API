const asyncHandler = require("../middleware/async");
const User = require("../models/user_model");
const mongoose = require("mongoose");
const path = require("path");
const fs = require("fs");

// @desc    Create a new student
// @route   POST /api/students
// @access  Public

exports.createUser = asyncHandler(async (req, res) => {
  const { fullName, email, username, password, phoneNumber, profilePicture } = req.body;

  console.log("Creating user with name:", fullName);

  // Check if the email already exists
  const existingEmail = await User.findOne({ email });
  if (existingEmail) {
    return res.status(400).json({ message: "Email already exists" });
  }

  // Check if the username already exists
  const existingUsername = await User.findOne({ username }).collation({
    locale: "en",
    strength: 2,
  }); // Case-insensitive check
  if (existingUsername) {
    return res.status(400).json({ message: "Username already exists" });
  }

  // Create the student
  const user = await User.create({
    name: fullName,
    email,
    username,
    password, // Password will be hashed automatically by the pre-save hook
    phoneNumber,
    profilePicture: profilePicture || "default-profile.png",
  });

  // Remove password from response
  const userResponse = user.toObject();
  delete userResponse.password;

  res.status(201).json({
    success: true,
    data: userResponse,
  });
});

// @desc    Login student
// @route   POST /api/students/login
// @access  Public

exports.loginUser = asyncHandler(async (req, res, next) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res
      .status(400)
      .json({ message: "Please provide an email and password" });
  }

  // Find user and include password
  const user = await User.findOne({ email }).select("+password");

  if (!user || !(await user.matchPassword(password))) {
    return res.status(401).json({ message: "Invalid credentials" });
  }

  // Sign JWT token
  const token = user.getSignedJwtToken();

  // Remove password from user object before sending
  const userResponse = user.toObject();
  delete userResponse.password;

  // Send both token and user data
  res.status(200).json({
    success: true,
    token,
    data: userResponse,
  });
}); 

// @desc    Get all students
// @route   GET /api/students
// @access  Public

exports.getAllUsers = asyncHandler(async (req, res) => {
  const users = await User.find();

  res.status(200).json({
    success: true,
    count: users.length,
    data: users,
  });
});

// @desc    Get a user by ID
// @route   GET /api/users/:id
// @access  Public


exports.getUserById = asyncHandler(async (req, res, next) => {
  const { id } = req.params;
  if (!mongoose.Types.ObjectId.isValid(id)) {
    return res.status(400).json({ message: "Invalid user ID" });
  }
  const user = await User.findById(id);
  if (!user) return res.status(404).json({ message: "User not found" });
  res.status(200).json({ success: true, data: user });
});


// @desc    Update a user
// @route   PUT /api/users/:id
// @access  Private

exports.updateUser = asyncHandler(async (req, res) => {
  const {
    name,
    fullName,
    email,
    username,
    password,
    phoneNumber,
    profilePicture,
    profileSetupCompleted,
  } = req.body;

  const user = await User.findById(req.params.id);

  if (!user) {
    return res.status(404).json({ message: "User not found" });
  }

  // Authorization check: Make sure user is updating their own profile
  if (user._id.toString() !== req.user._id.toString()) {
    return res.status(403).json({
      message: "Not authorized to update this user profile"
    });
  }

  // Update the user fields
  user.name = name || fullName || user.name;
  user.email = email || user.email;
  user.username = username || user.username;
  user.phoneNumber = phoneNumber ?? user.phoneNumber;
  user.profilePicture = profilePicture || user.profilePicture;
  if (typeof profileSetupCompleted === "boolean") {
    user.profileSetupCompleted = profileSetupCompleted;
  }

  // Only update password if provided (will be hashed by pre-save hook)
  if (password) {
    user.password = password;
  }

  await user.save();

  res.status(200).json({
    success: true,
    data: user,
  });
});

// @desc    Delete a user
// @route   DELETE /api/users/:id
// @access  Private

exports.deleteUser = asyncHandler(async (req, res) => {
  const user = await User.findById(req.params.id);

  if (!user) {
    return res.status(404).json({ message: "User not found" });
  }

  // Authorization check: Make sure user is deleting their own profile
  if (user._id.toString() !== req.user._id.toString()) {
    return res.status(403).json({
      message: "Not authorized to delete this user profile"
    });
  }

  // Remove the user's profile picture if it exists
  if (
    user.profilePicture &&
    user.profilePicture !== "default-profile.png"
  ) {
    const profilePicturePath = path.join(
      __dirname,
      "../public/profile_pictures",
      user.profilePicture
    );
    if (fs.existsSync(profilePicturePath)) {
      fs.unlinkSync(profilePicturePath);
    }
  }

  await User.findByIdAndDelete(req.params.id);

  res.status(200).json({
    success: true,
    message: "User deleted successfully",
  });
});

// @desc Upload Single Image
// @route POST /api/v1/auth/upload
// @access Private

exports.uploadProfilePicture = asyncHandler(async (req, res, next) => {
  if (!req.file) {
    return res.status(400).json({ success: false, message: "Please upload a file" });
  }

  // Optional: check for file size
  if (req.file.size > process.env.MAX_FILE_UPLOAD) {
    return res.status(400).json({
      success: false,
      message: `Please upload an image less than ${process.env.MAX_FILE_UPLOAD} bytes`,
    });
  }

  // Update the user document in MongoDB
  const updatedUser = await User.findByIdAndUpdate(
    req.user.id,                  // make sure your auth middleware sets req.user
    { profilePicture: req.file.filename }, // save the new filename
    { new: true }
  );

  res.status(200).json({
    success: true,
    data: updatedUser.profilePicture, // return new filename
  });
});


// Get token from model , create cookie and send response
const sendTokenResponse = (Student, statusCode, res) => {
  const token = Student.getSignedJwtToken();

  const options = {
    //Cookie will expire in 30 days
    expires: new Date(
      Date.now() + process.env.JWT_COOKIE_EXPIRE * 24 * 60 * 60 * 1000
    ),
    httpOnly: true,
  };

  // Cookie security is false .if you want https then use this code. do not use in development time
  if (process.env.NODE_ENV === "production") {
    options.secure = true;
  }
  //we have created a cookie with a token

  res
    .status(statusCode)
    .cookie("token", token, options) // key , value ,options
    .json({
      success: true,
      token,
    });
};
