import jwt from "jsonwebtoken";

type Payload = {
  user: {
    id: string;
    email: string;
    role?: string;
  };
};

export function createToken(payload: Payload, secret: string) {
  return jwt.sign(payload, secret, {
    expiresIn: "1d", // 1 day session
  });
}

export function verifyToken(token: string, secret: string) {
  try {
    const decoded = jwt.verify(token, secret);
    return decoded as Payload;
  } catch (err) {
    return null;
  }
}