import mongoose from "mongoose";

let dbState = {
  connected: false,
  mode: "local-json-fallback",
  uriConfigured: Boolean(process.env.MONGO_URI),
  lastError: null,
};

export async function connectDatabase(mongoUri = process.env.MONGO_URI) {
  const uri = (mongoUri || "").trim();
  if (!uri) {
    dbState = {
      connected: false,
      mode: "local-json-fallback",
      uriConfigured: false,
      lastError: "MONGO_URI not configured",
    };
    return dbState;
  }

  try {
    await mongoose.connect(uri, {
      serverSelectionTimeoutMS: 2000,
    });
    dbState = {
      connected: true,
      mode: "mongodb",
      uriConfigured: true,
      lastError: null,
    };
    console.log(`[db] Connected to MongoDB (${mongoose.connection.name})`);
  } catch (err) {
    dbState = {
      connected: false,
      mode: "local-json-fallback",
      uriConfigured: true,
      lastError: err.message,
    };
    console.log(`[db] MongoDB unavailable (${err.message}); using local JSON persistence fallback.`);
  }
  return dbState;
}

export function getDbStatus() {
  return {
    connected: mongoose.connection.readyState === 1,
    mode: mongoose.connection.readyState === 1 ? "mongodb" : "local-json-fallback",
    uriConfigured: Boolean(process.env.MONGO_URI),
    lastError: dbState.lastError,
  };
}

export async function disconnectDatabase() {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }
}
