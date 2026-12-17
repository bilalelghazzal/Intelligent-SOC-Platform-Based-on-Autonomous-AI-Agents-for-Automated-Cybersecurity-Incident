require("dotenv").config();
const express = require("express");
const cors = require("cors");
const connectDB = require("./config/db");

const app = express();
app.use(cors());
app.use(express.json());

app.get("/health", (req, res) =>
  res.json({
    status: "ok",
  }),
);

app.use("/alerts", require("./routes/alerts.routes"));

const PORT = process.env.PORT || 5000;

connectDB()
  .then(() =>
    app.listen(PORT, () => console.log(`Backend sur http://localhost:${PORT}`)),
  )
  .catch((err) => {
    console.error("Erreur MongoDB :", err.message);
    process.exit(1);
  });
