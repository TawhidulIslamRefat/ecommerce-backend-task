const express = require("express");
require("dotenv").config();
const cors = require("cors");
const { MongoClient, ObjectId, ServerApiVersion } = require("mongodb");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const stripe = require("stripe")(process.env.STRIPE_SECRET);

const app = express();
const port = process.env.PORT || 3000;

/* middleWare */
app.use(cors());
app.use(express.json());

const uri = `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.fcwgrle.mongodb.net/?appName=Cluster0`;

const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

let db;

async function connectDB() {
  try {
    await client.connect();
    db = client.db("ecommerce-db");
    await client.db("admin").command({ ping: 1 });
    console.log("MongoDB connected successfully");
  } catch (err) {
    console.error(err);
  }
}
connectDB().catch(console.dir);

// Auth Middleware 
const authMiddleware = async (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ msg: "No token provided" });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await db
      .collection("users")
      .findOne({ _id: new ObjectId(decoded.id) });
    if (!user) return res.status(401).json({ msg: "User not found" });
    req.user = user;
    next();
  } catch (err) {
    res.status(401).json({ msg: "Invalid token" });
  }
};

//  Routes 

//  Auth Routes 
app.post("/api/auth/register", async (req, res) => {
  const { name, email, password } = req.body;
  try {
    const existing = await db.collection("users").findOne({ email });
    if (existing) return res.status(400).json({ msg: "Email already exists" });

    const hashed = await bcrypt.hash(password, 10);
    const result = await db.collection("users").insertOne({
      name,
      email,
      password: hashed,
    });

    const token = jwt.sign({ id: result.insertedId }, process.env.JWT_SECRET);
    res.json({ token });
  } catch (err) {
    res.status(400).json({ msg: err.message });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await db.collection("users").findOne({ email });
    if (!user) return res.status(400).json({ msg: "User not found" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ msg: "Invalid password" });

    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET);
    res.json({ token });
  } catch (err) {
    res.status(400).json({ msg: err.message });
  }
});

//  User Profile 
app.get("/api/users/me", authMiddleware, (req, res) => {
  const { password, ...user } = req.user;
  res.json(user);
});

//  Products 
app.post("/api/products", authMiddleware, async (req, res) => {
  try {
    const result = await db.collection("products").insertOne(req.body);
    const product = await db
      .collection("products")
      .findOne({ _id: result.insertedId });
    res.json(product);
  } catch (err) {
    res.status(400).json({ msg: err.message });
  }
});

app.get("/api/products", async (req, res) => {
  try {
    const products = await db.collection("products").find().toArray();
    res.json(products);
  } catch (err) {
    res.status(400).json({ msg: err.message });
  }
});

// Payment ---
app.post("/api/orders", authMiddleware, async (req, res) => {
  try {
    const { products, total } = req.body;

    const result = await db.collection("orders").insertOne({
      userId: req.user._id,
      products,
      total,
      status: "pending",
    });

    const order = await db
      .collection("orders")
      .findOne({ _id: result.insertedId });

    const paymentIntent = await stripe.paymentIntents.create({
      amount: total * 100, 
      currency: "usd",
      metadata: { order_id: order._id.toString() },
    });

    res.json({ order, clientSecret: paymentIntent.client_secret });
  } catch (err) {
    res.status(400).json({ msg: err.message });
  }
});

// Stripe Webhook 
app.post(
  "/api/payments/webhook",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    const sig = req.headers["stripe-signature"];
    let event;
    try {
      event = stripe.webhooks.constructEvent(
        req.body,
        sig,
        process.env.STRIPE_WEBHOOK_SECRET,
      );
    } catch (err) {
      return res.status(400).send(`Webhook Error: ${err.message}`);
    }

    const orderId = new ObjectId(event.data.object.metadata.order_id);

    if (event.type === "payment_intent.succeeded") {
      await db
        .collection("orders")
        .updateOne({ _id: orderId }, { $set: { status: "paid" } });
    }

    if (event.type === "payment_intent.payment_failed") {
      await db
        .collection("orders")
        .updateOne({ _id: orderId }, { $set: { status: "failed" } });
    }

    res.json({ received: true });
  },
);

app.listen(port, () => {
  console.log(`ecommerce-backend is running on port :${port}`);
});
