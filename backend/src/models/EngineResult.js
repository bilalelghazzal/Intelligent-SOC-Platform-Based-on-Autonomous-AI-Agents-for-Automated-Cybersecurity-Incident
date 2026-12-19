const mongoose = require("mongoose");

const iocSchema = new mongoose.Schema(
  {
    type: { type: String },
    value: mongoose.Schema.Types.Mixed,
    role: String,
  },
  { _id: false },
);

const engineResultSchema = new mongoose.Schema(
  {
    alertId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Alert",
      required: true,
    },

    flowId: {
      type: String,
      required: true,
    },

    iocs: [iocSchema],
    features: mongoose.Schema.Types.Mixed,
    score: Number,
    falsePositive: Boolean,
    attackType: String,
    probabilities: mongoose.Schema.Types.Mixed,
  },
  { timestamps: true },
);

module.exports = mongoose.model(
  "EngineResult",
  engineResultSchema,
  "engineresult",
);
