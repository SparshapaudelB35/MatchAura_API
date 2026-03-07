const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const userSchema = new mongoose.Schema({
  name: {
    type: String,
    required: true,
    trim: true,
  },
  email: {
    type: String,
    required: [true, "Please add an email"],
    unique: true,
    trim: true,
    lowercase: true,
    match: [
      /^\w+([\.-]?\w+)*@\w+([\.-]?\w+)*(\.\w{2,3})+$/,
      "Please add a valid email",
    ],
  },
  username: {
    type: String,
    required: true,
    unique: true,
    trim: true,
  },
  password: {
    type: String,
    required: [true, "Please add a password"],
    minlength: 6,
    select: false, // Don't include password in queries by default
  },
  phoneNumber: {
    type: String,
    required: false,
    trim: true,
  },
  profilePicture: {
    type: String,
    default: "default-profile.png",
    trim: true,
  },
  bio: {
    type: String,
    default: "",
    trim: true,
  },
  gender: {
    type: String,
    enum: ["Male", "Female", "Others", ""],
    default: "",
  },
  interests: {
    type: [String],
    default: [],
  },
  galleryImages: {
    type: [String],
    default: [],
  },
  likedUsers: [
    {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
    },
  ],
  likesReceived: [
    {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
    },
  ],
  swipedUsers: [
    {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
    },
  ],
  birthDate: {
    type: Date,
    default: null,
  },
  profileSetupCompleted: {
    type: Boolean,
    default: false,
  },
  passwordResetOtp: {
    type: String,
    select: false,
    default: null,
  },
  passwordResetOtpExpire: {
    type: Date,
    select: false,
    default: null,
  },
  createdAt: {
    type: Date,
    default: Date.now,
  },
});

// Encrypt password using bcrypt before saving
userSchema.pre("save", async function () {
  if (!this.isModified("password")) {
    return;
  }
  const salt = await bcrypt.genSalt(10);
  this.password = await bcrypt.hash(this.password, salt);
});

// Sign JWT and return
userSchema.methods.getSignedJwtToken = function () {
  return jwt.sign({ id: this._id }, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRE,
  });
};

// Match user entered password to hashed password in database
userSchema.methods.matchPassword = async function (enteredPassword) {
  return await bcrypt.compare(enteredPassword, this.password);
};

// Generate and store a hashed password reset OTP (10 min expiry)
userSchema.methods.generatePasswordResetOtp = function () {
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  this.passwordResetOtp = crypto.createHash("sha256").update(otp).digest("hex");
  this.passwordResetOtpExpire = Date.now() + 10 * 60 * 1000;
  return otp;
};

module.exports = mongoose.model("User", userSchema);
