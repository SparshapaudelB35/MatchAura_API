const asyncHandler = require("../middleware/async");
const User = require("../models/user_model");
const Message = require("../models/message_model");
const mongoose = require("mongoose");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const nodemailer = require("nodemailer");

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

// @desc    Send forgot-password OTP to email
// @route   POST /api/users/forgot-password/send-otp
// @access  Public
exports.sendForgotPasswordOtp = asyncHandler(async (req, res) => {
  const { email } = req.body || {};

  if (!email) {
    return res.status(400).json({ message: "Email is required" });
  }

  const smtpHost = process.env.SMTP_HOST || "smtp.gmail.com";
  const smtpPort = Number(process.env.SMTP_PORT) || 587;
  const smtpEmail = process.env.SMTP_EMAIL;
  const smtpPass = process.env.SMTP_PASS;
  const smtpFromName = process.env.SMTP_FROM_NAME || "Match Aura";

  if (!smtpEmail || !smtpPass) {
    return res.status(500).json({
      message: "Email service is not configured (SMTP_EMAIL / SMTP_PASS)",
    });
  }

  const user = await User.findOne({ email }).select("+passwordResetOtp +passwordResetOtpExpire");
  if (!user) {
    // Don't reveal whether email exists.
    return res.status(200).json({
      success: true,
      message: "If this email exists, an OTP has been sent",
    });
  }

  const otp = user.generatePasswordResetOtp();
  await user.save({ validateBeforeSave: false });

  const transporter = nodemailer.createTransport({
    host: smtpHost,
    port: smtpPort,
    secure: false,
    auth: {
      user: smtpEmail,
      pass: smtpPass,
    },
  });

  try {
    await transporter.sendMail({
      from: `"${smtpFromName}" <${smtpEmail}>`,
      to: email,
      subject: "Match Aura Password Reset OTP",
      text: `Your OTP is ${otp}. It will expire in 10 minutes.`,
      html: `<p>Your OTP is <b>${otp}</b>.</p><p>It will expire in 10 minutes.</p>`,
    });
  } catch (mailError) {
    return res.status(500).json({
      message:
        "Failed to send OTP email. Check SMTP_EMAIL/SMTP_PASS (Gmail App Password).",
      error: mailError?.message || "SMTP error",
    });
  }

  res.status(200).json({
    success: true,
    message: "OTP sent to your email",
  });
});

// @desc    Verify OTP and reset password
// @route   POST /api/users/forgot-password/verify-otp
// @access  Public
exports.verifyForgotPasswordOtp = asyncHandler(async (req, res) => {
  const { email, otp, newPassword, confirmPassword } = req.body || {};

  if (!email || !otp || !newPassword || !confirmPassword) {
    return res.status(400).json({
      message: "Email, OTP, new password and confirm password are required",
    });
  }

  if (newPassword !== confirmPassword) {
    return res.status(400).json({ message: "Passwords do not match" });
  }

  if (String(newPassword).length < 6) {
    return res
      .status(400)
      .json({ message: "Password must be at least 6 characters" });
  }

  const hashedOtp = crypto.createHash("sha256").update(String(otp)).digest("hex");

  const user = await User.findOne({
    email,
    passwordResetOtp: hashedOtp,
    passwordResetOtpExpire: { $gt: Date.now() },
  }).select("+password +passwordResetOtp +passwordResetOtpExpire");

  if (!user) {
    return res.status(400).json({ message: "Invalid or expired OTP" });
  }

  user.password = newPassword;
  user.passwordResetOtp = null;
  user.passwordResetOtpExpire = null;
  await user.save();

  res.status(200).json({
    success: true,
    message: "Password reset successfully",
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
    bio,
    gender,
    interests,
    galleryImages,
    birthDate,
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

  const nextProfileSetupCompleted =
    typeof profileSetupCompleted === "boolean"
      ? profileSetupCompleted
      : user.profileSetupCompleted;

  // Update the user fields
  user.name = name || fullName || user.name;
  user.email = email || user.email;
  user.username = username || user.username;
  user.phoneNumber = phoneNumber ?? user.phoneNumber;
  // Persist profile picture only after profile setup is completed.
  if (profilePicture && nextProfileSetupCompleted) {
    user.profilePicture = profilePicture;
  }
  user.bio = typeof bio === "string" ? bio : user.bio;
  user.gender = typeof gender === "string" ? gender : user.gender;
  user.interests = Array.isArray(interests) ? interests : user.interests;
  user.galleryImages = Array.isArray(galleryImages) ? galleryImages : user.galleryImages;
  user.birthDate = birthDate ? new Date(birthDate) : user.birthDate;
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

  const userId = user._id;

  // Delete all user-uploaded images linked to this account.
  const filesToDelete = new Set();
  if (user.profilePicture && user.profilePicture !== "default-profile.png") {
    filesToDelete.add(user.profilePicture);
  }
  (user.galleryImages || []).forEach((fileName) => {
    if (fileName && fileName !== "default-profile.png") {
      filesToDelete.add(fileName);
    }
  });

  for (const fileName of filesToDelete) {
    const filePath = path.join(__dirname, "../public/profile_pictures", fileName);
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  }

  // Remove user references from other users and delete related messages.
  await Promise.all([
    Message.deleteMany({
      $or: [{ sender: userId }, { receiver: userId }],
    }),
    User.updateMany(
      { _id: { $ne: userId } },
      {
        $pull: {
          likedUsers: userId,
          likesReceived: userId,
          swipedUsers: userId,
        },
      }
    ),
  ]);

  await User.findByIdAndDelete(userId);

  res.status(200).json({
    success: true,
    message: "Account deleted successfully",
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

  res.status(200).json({
    success: true,
    data: req.file.filename, // return uploaded filename; persist later on profile completion
  });
});

// @desc    Like a user (swipe right)
// @route   POST /api/users/:id/like
// @access  Private
exports.likeUser = asyncHandler(async (req, res) => {
  const targetUserId = req.params.id;
  const myUserId = req.user._id.toString();

  if (!mongoose.Types.ObjectId.isValid(targetUserId)) {
    return res.status(400).json({ message: "Invalid user ID" });
  }

  if (targetUserId === myUserId) {
    return res.status(400).json({ message: "You cannot like yourself" });
  }

  const [targetUser, currentUser] = await Promise.all([
    User.findById(targetUserId),
    User.findById(myUserId),
  ]);

  if (!targetUser || !currentUser) {
    return res.status(404).json({ message: "User not found" });
  }

  if (!targetUser.likesReceived.some((id) => id.toString() === myUserId)) {
    targetUser.likesReceived.push(currentUser._id);
  }

  if (!currentUser.likedUsers.some((id) => id.toString() === targetUserId)) {
    currentUser.likedUsers.push(targetUser._id);
  }
  if (!currentUser.swipedUsers.some((id) => id.toString() === targetUserId)) {
    currentUser.swipedUsers.push(targetUser._id);
  }

  await Promise.all([targetUser.save(), currentUser.save()]);

  res.status(200).json({
    success: true,
    message: "User liked successfully",
  });
});

// @desc    Pass a user (swipe up/left)
// @route   POST /api/users/:id/pass
// @access  Private
exports.passUser = asyncHandler(async (req, res) => {
  const targetUserId = req.params.id;
  const myUserId = req.user._id.toString();

  if (!mongoose.Types.ObjectId.isValid(targetUserId)) {
    return res.status(400).json({ message: "Invalid user ID" });
  }

  if (targetUserId === myUserId) {
    return res.status(400).json({ message: "You cannot pass yourself" });
  }

  const currentUser = await User.findById(myUserId);
  if (!currentUser) {
    return res.status(404).json({ message: "User not found" });
  }

  if (!currentUser.swipedUsers.some((id) => id.toString() === targetUserId)) {
    currentUser.swipedUsers.push(targetUserId);
    await currentUser.save();
  }

  res.status(200).json({
    success: true,
    message: "User passed successfully",
  });
});

// @desc    Get users who liked me
// @route   GET /api/users/me/likes
// @access  Private
exports.getMyLikes = asyncHandler(async (req, res) => {
  const me = await User.findById(req.user._id).select("likesReceived");
  if (!me) {
    return res.status(404).json({ message: "User not found" });
  }

  const users = await User.find({
    _id: { $in: me.likesReceived },
    profileSetupCompleted: true,
  }).select("name profilePicture birthDate bio galleryImages gender interests");

  res.status(200).json({
    success: true,
    count: users.length,
    data: users,
  });
});

// @desc    Get mutual matches (both users liked each other)
// @route   GET /api/users/me/matches
// @access  Private
exports.getMyMatches = asyncHandler(async (req, res) => {
  const me = await User.findById(req.user._id).select("likesReceived likedUsers");
  if (!me) {
    return res.status(404).json({ message: "User not found" });
  }

  const likesReceivedSet = new Set(me.likesReceived.map((id) => id.toString()));
  const matchedIds = me.likedUsers
    .map((id) => id.toString())
    .filter((id) => likesReceivedSet.has(id));

  const users = await User.find({
    _id: { $in: matchedIds },
    profileSetupCompleted: true,
  }).select("name profilePicture birthDate bio galleryImages gender interests");

  res.status(200).json({
    success: true,
    count: users.length,
    data: users,
  });
});

// @desc    Get my conversations list (last message per matched user)
// @route   GET /api/users/me/conversations
// @access  Private
exports.getMyConversations = asyncHandler(async (req, res) => {
  const myUserId = req.user._id.toString();

  const me = await User.findById(myUserId).select("likesReceived likedUsers");
  if (!me) {
    return res.status(404).json({ message: "User not found" });
  }

  const likesReceivedSet = new Set(me.likesReceived.map((id) => id.toString()));
  const matchedIds = me.likedUsers
    .map((id) => id.toString())
    .filter((id) => likesReceivedSet.has(id));

  if (matchedIds.length === 0) {
    return res.status(200).json({
      success: true,
      count: 0,
      data: [],
    });
  }

  const lastMessages = await Message.aggregate([
    {
      $match: {
        $or: [
          { sender: new mongoose.Types.ObjectId(myUserId) },
          { receiver: new mongoose.Types.ObjectId(myUserId) },
        ],
      },
    },
    { $sort: { createdAt: -1 } },
    {
      $project: {
        sender: 1,
        receiver: 1,
        text: 1,
        createdAt: 1,
        otherUser: {
          $cond: [
            { $eq: ["$sender", new mongoose.Types.ObjectId(myUserId)] },
            "$receiver",
            "$sender",
          ],
        },
      },
    },
    {
      $group: {
        _id: "$otherUser",
        lastMessage: { $first: "$text" },
        lastMessageAt: { $first: "$createdAt" },
      },
    },
  ]);

  const unreadBySender = await Message.aggregate([
    {
      $match: {
        receiver: new mongoose.Types.ObjectId(myUserId),
        isRead: false,
      },
    },
    {
      $group: {
        _id: "$sender",
        unreadCount: { $sum: 1 },
      },
    },
  ]);

  const matchedUsers = await User.find({
    _id: { $in: matchedIds },
    profileSetupCompleted: true,
  }).select("name profilePicture birthDate bio galleryImages gender interests");

  const lastByUserId = new Map(
    lastMessages.map((item) => [item._id.toString(), item])
  );
  const unreadByUserId = new Map(
    unreadBySender.map((item) => [item._id.toString(), item.unreadCount || 0])
  );

  const data = matchedUsers
    .map((user) => {
      const msg = lastByUserId.get(user._id.toString());
      return {
        _id: user._id,
        name: user.name,
        profilePicture: user.profilePicture,
        birthDate: user.birthDate,
        bio: user.bio,
        galleryImages: user.galleryImages,
        gender: user.gender,
        interests: user.interests,
        lastMessage: msg?.lastMessage || "",
        lastMessageAt: msg?.lastMessageAt || null,
        unreadCount: unreadByUserId.get(user._id.toString()) || 0,
      };
    })
    .sort((a, b) => {
      const aTime = a.lastMessageAt ? new Date(a.lastMessageAt).getTime() : 0;
      const bTime = b.lastMessageAt ? new Date(b.lastMessageAt).getTime() : 0;
      return bTime - aTime;
    });

  res.status(200).json({
    success: true,
    count: data.length,
    data,
  });
});

// @desc    Get conversation messages with a matched user
// @route   GET /api/users/:id/messages
// @access  Private
exports.getConversationWithUser = asyncHandler(async (req, res) => {
  const targetUserId = req.params.id;
  const myUserId = req.user._id.toString();

  if (!mongoose.Types.ObjectId.isValid(targetUserId)) {
    return res.status(400).json({ message: "Invalid user ID" });
  }

  if (targetUserId === myUserId) {
    return res.status(400).json({ message: "Invalid conversation user" });
  }

  const [me, targetUser] = await Promise.all([
    User.findById(myUserId).select("likedUsers likesReceived"),
    User.findById(targetUserId).select("_id"),
  ]);

  if (!me || !targetUser) {
    return res.status(404).json({ message: "User not found" });
  }

  const iLikeTarget = me.likedUsers.some((id) => id.toString() === targetUserId);
  const targetLikesMe = me.likesReceived.some((id) => id.toString() === targetUserId);

  if (!iLikeTarget || !targetLikesMe) {
    return res.status(403).json({ message: "You can only chat with matches" });
  }

  // Mark incoming unread messages as read when conversation is opened.
  await Message.updateMany(
    {
      sender: targetUserId,
      receiver: myUserId,
      isRead: false,
    },
    {
      $set: { isRead: true, readAt: new Date() },
    }
  );

  const messages = await Message.find({
    $or: [
      { sender: myUserId, receiver: targetUserId },
      { sender: targetUserId, receiver: myUserId },
    ],
  })
    .sort({ createdAt: 1 })
    .select("sender receiver text createdAt isRead readAt");

  res.status(200).json({
    success: true,
    count: messages.length,
    data: messages,
  });
});

// @desc    Send a message to a matched user
// @route   POST /api/users/:id/messages
// @access  Private
exports.sendMessageToUser = asyncHandler(async (req, res) => {
  const targetUserId = req.params.id;
  const myUserId = req.user._id.toString();
  const text = (req.body?.text || "").trim();

  if (!mongoose.Types.ObjectId.isValid(targetUserId)) {
    return res.status(400).json({ message: "Invalid user ID" });
  }

  if (targetUserId === myUserId) {
    return res.status(400).json({ message: "Invalid conversation user" });
  }

  if (!text) {
    return res.status(400).json({ message: "Message text is required" });
  }

  const [me, targetUser] = await Promise.all([
    User.findById(myUserId).select("likedUsers likesReceived"),
    User.findById(targetUserId).select("_id"),
  ]);

  if (!me || !targetUser) {
    return res.status(404).json({ message: "User not found" });
  }

  const iLikeTarget = me.likedUsers.some((id) => id.toString() === targetUserId);
  const targetLikesMe = me.likesReceived.some((id) => id.toString() === targetUserId);

  if (!iLikeTarget || !targetLikesMe) {
    return res.status(403).json({ message: "You can only chat with matches" });
  }

  const message = await Message.create({
    sender: myUserId,
    receiver: targetUserId,
    text,
    isRead: false,
  });

  res.status(201).json({
    success: true,
    data: message,
  });
});

// @desc    Get total unread messages count for current user
// @route   GET /api/users/me/messages/unread-count
// @access  Private
exports.getUnreadMessageCount = asyncHandler(async (req, res) => {
  const myUserId = req.user._id.toString();

  const unreadCount = await Message.countDocuments({
    receiver: myUserId,
    isRead: false,
  });

  res.status(200).json({
    success: true,
    data: { unreadCount },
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
