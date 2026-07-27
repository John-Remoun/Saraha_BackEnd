import { redisClient } from "../../DB/index.js";

export const baseRevokeTokenKey = ({ userId }) => {
  return `revokeToken::${userId}`;
};

export const revokeTokenKey = ({ userId, jti }) => {
  return `${baseRevokeTokenKey(userId)}::${jti}`;
};

export const otpKey = ({ email}) => {
  return `otp::User::${email}`;
};
 
export const otpMaxRequestKey = ({ email}) => {
  return `otp::User::${email}::Request`;
};

export const otpBlockKey = ({ email}) => {
  return `otp::User::${email}::Block::Request`;
};

export const forgotPasswordLinkKey = ({userId} = {}) => {
  return `ForgotPasswordLink::User::${userId}`
}

export const set = async ({ key, value, ttl, parse = false } = {}) => {
  try {
    if (parse) {
      value = JSON.stringify(value);
    }
    if (ttl) {
      return await redisClient.set(key, value, { EX: ttl });
    }
    await redisClient.set(key, value);
  } catch (error) {
    console.log(`Fail to redis set operation`);
  }
};

export const get = async ({ key, parse = false } = {}) => {
  try {

    if (!key) {
      throw new Error("Redis key is required")
    }

    const data = await redisClient.get(key);

    return parse && data ? JSON.parse(data) : data;

  } catch (error) {
    console.log(`Fail to redis get operation`);
  }
};
export const update = async (key, value, ttl = null) => {
  try {
    const exists = await redisClient.exists(key);
    if (!exists) return false;
    return await redisClient.set(key, value, { EX: ttl });
  } catch (error) {
    console.error("Redis UPDATE error:", error);
    return false;
  }
};

export const deleteKey = async (key) => {
  try {
    const result = await redisClient.del(key);
    return result === 1;
  } catch (error) {
    console.error("Redis DELETE error:", error);
    return false;
  }
};

export const expire = async (key, ttl) => {
  try {
    const result = await redisClient.expire(key, ttl);
    return result === 1;
  } catch (error) {
    console.error("Redis EXPIRE error:", error);
    return false;
  }
};

export const ttl = async (key) => {
  try {
    return await redisClient.ttl(key);
  } catch (error) {
    console.error("Redis TTL error:", error);
    return -2;
  }
};

export const allKeysByPrefix = async (baseKey) => {
  return await redisClient.keys(baseKey);
};

export const keys = async(prefix)=>{
  try {
    return await redisClient.keys(`${prefix}*`)
  } catch (error) {
    console.log(`Fail in redis keys operation ${error}`);
  }
};