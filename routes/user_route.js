const express = require("express");
const router = express.Router();
const upload = require("../middleware/uploads");
const { protect } = require("../middleware/auth");

const {
  createUser,
  getAllUsers,
  getUserById,
  updateUser,
  deleteUser,
  loginUser,
  sendForgotPasswordOtp,
  verifyForgotPasswordOtp,
  uploadProfilePicture,
  likeUser,
  passUser,
  getMyLikes,
  getMyMatches,
  getMyConversations,
  getConversationWithUser,
  sendMessageToUser,
  getUnreadMessageCount,
} = require("../controllers/user_controller");

router.post("/upload",protect, upload.uploadImage.single("profilePicture"), uploadProfilePicture);

router.post("/forgot-password/send-otp", sendForgotPasswordOtp);
router.post("/forgot-password/verify-otp", verifyForgotPasswordOtp);
router.post("/signup", createUser);
router.get("/", protect, getAllUsers); // Protected - prevents user enumeration
router.get("/me/likes", protect, getMyLikes);
router.get("/me/matches", protect, getMyMatches);
router.get("/me/conversations", protect, getMyConversations);
router.get("/me/messages/unread-count", protect, getUnreadMessageCount);
router.post("/login", loginUser);
router.post("/:id/like", protect, likeUser);
router.post("/:id/pass", protect, passUser);
router.get("/:id/messages", protect, getConversationWithUser);
router.post("/:id/messages", protect, sendMessageToUser);
router.put("/:id", protect, updateUser);
router.delete("/:id", protect, deleteUser);
router.get("/:id", protect, getUserById);

module.exports = router;
