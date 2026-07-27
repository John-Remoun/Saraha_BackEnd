import { providerEnum } from "../../common/enums/user.enum.js";
import {
  BadRequestException,
  ConflictException,
  NotFoundException,
} from "../../common/utils/response/error.response.js";
import {
  UserModel,
  create,
  createOne,
  findOne,
  findOneAndUpdate,
  updateOne,
} from "../../DB/index.js";
import {
  compareHash,
  generateHash,
} from "../../common/utils/security/hash.security.js";
import { encrypt } from "../../common/utils/security/encryption.security.js";
import { createLoginCredentials } from "../../common/utils/security/token.security.js";
import { OAuth2Client } from "google-auth-library";
import { CLIENT_IDS, ORIGINS } from "../../../config/config.service.js";
import { sendEmail } from "../../common/utils/email/send.email.js";
import { emailTemplate } from "../../common/utils/email/template.email .js";
import { createNumberOtp } from "../../common/utils/otp.js";
import {
  baseRevokeTokenKey,
  deleteKey,
  get,
  keys,
  otpBlockKey,
  otpKey,
  otpMaxRequestKey,
  set,
  ttl,
  forgotPasswordLinkKey,
} from "../../common/services/redis.service.js";
import { emailEnum } from "../../common/enums/email.enum.js";
import { randomUUID } from "crypto";

const generateAndSendConfirmEmailOtp = async (email) => {
  
  const code = createNumberOtp();
  await set({
    key: otpKey(email),
    value: await generateHash(code.toString()),
    ttl: 120,
  });

  const checkOtpMaxTrail = await get(otpMaxRequestKey(email));
  if (checkOtpMaxTrail && checkOtpMaxTrail >= 3) {
    const blokKey = otpBlockKey(email);
    if (!(await get(blokKey))) {
      await set({
        key: otpBlockKey(email),
        value: 0,
        ttl: 300,
      });
    }
    throw ConflictException({
      message: "End Trail Count Please Try Again After 5 MIN",
    });
  }

  await set({
    key: otpMaxRequestKey(email),
    value: 0,
    ttl: 300,
  });

  await sendEmail({
    to: email,
    subject: "confirm-email",
    html: emailTemplate({ code, title: "confirm-email" }),
  });
  return;
};

const verifyEmailOtp = async ({email, subject = emailEnum.ConfirmEmail, title = "Verify Account"} = {}) => {
  
  // Check block condition
  const blockKey = otpBlockKey({email, type:subject})
  const remainingBlockTime = await ttl(blockKey) 
  if (remainingBlockTime > 0) {
    throw ConflictException({message:`You have reached max trial count please try again after ${remainingBlockTime} seconds`})
  }

  const oldCodeTTl = await ttl(otpKey({email,type:subject}))
  if (oldCodeTTl > 0 ) {
    throw ConflictException({message:`Sorry we cannot send new otp until the first one expires, try again after ${oldCodeTTl}`})
  }
  // Check max trial count 
  const maxTrialCountKey = otpMaxRequestKey({email, type:subject})
  const checkMaxOtpRequest = Number(await get(maxTrialCountKey) || 0)

  
  if (checkMaxOtpRequest >= 3) {
    await set({
      key: otpBlockKey({email, type:subject}),
      value: 0,
      ttl: 300
    })
  
    throw ConflictException({message:`You have reached max trial count please try again after 300 seconds`})
  }

  const code = await createNumberOtp()
  await set({
    key: otpKey({email, type:subject}),
    value: await generateHash(`${code}`),
    ttl: 120
  })

  
  
  await sendEmail({
    to: email,
    subject,
    html: emailTemplate({code, title})
  })

  checkMaxOtpRequest > 0 ? await increment(maxTrialCountKey) : await set({key:maxTrialCountKey , value: 1, ttl:300})
  
  return;
}

export const signup = async (inputs) => {
  const { username, email, password, phone } = inputs;

  const checkUserExist = await findOne({
    model: UserModel,
    filter: { email },
  });

  if (checkUserExist) {
    return ConflictException({ message: "Email exists" });
  }

  const user = await createOne({
    model: UserModel,
    data: [
      {
        username,
        email,
        password: await generateHash(password),
        phone: await encrypt(phone),
        provider: providerEnum.System,
        confirmEmail: null,
      },
    ],
  });

  await generateAndSendConfirmEmailOtp(email);

  return user;
};

export const confirmEmail = async (inputs) => {
  const { email, otp } = inputs;

  const account = await findOne({
    model: UserModel,
    filter: {
      email,
      provider: providerEnum.System,
    },
  });

  if (!account) {
    throw NotFoundException({ message: "Fail To Find This Account" });
  }

  const hashOtp = await get({ key: otpKey(email) });

  if (!(await compareHash(otp, hashOtp))) {
    throw ConflictException({ message: "Invalid OTP" });
  }

  account.confirmEmail = new Date();
  await account.save();
  return;
};

export const reSendConfirmEmail = async (inputs) => {
  const { email } = inputs;

  const account = await findOne({
    model: UserModel,
    filter: {
      email,
      provider: providerEnum.System,
    },
  });

  if (!account) {
    throw NotFoundException({ message: "Fail To Find This Account" });
  }

  const rimingTime = await ttl({ key: otpKey(email) });
  if (rimingTime > 0) {
    throw ConflictException({
      message: `cannot provide new OTP now please use the last OTP {${rimingTime}`,
    });
  }

  await generateAndSendConfirmEmailOtp(email);

  return;
};

export const requestForgotPasswordLink = async ({email} = {}, issuer) => {
  const account = await findOne({
    model:UserModel, 
    filter:{
      email,
      confirmEmail:{$exists:true},
      provider:providerEnum.System
    }
  })
  if (!account) {
    throw NotFoundException({message:"Invalid Account"})
  }

  const token = randomUUID()
  await set({
    key: forgotPasswordLinkKey({userId: account._id}),
    value: await generateHash(token),
    ttl: 900
  })

  const origin = Array.isArray(ORIGINS) && ORIGINS.length ? ORIGINS[0] : issuer;
  const resetLink = `${origin}/auth/reset-password?userId=${account._id}&token=${token}`;

  await sendEmail({
    to: email,
    subject: emailEnum.ForgetPassword,
    html: emailTemplate({code:`<a href="${resetLink}">Reset Password</a>`, title:"Reset Password"})
  })

  return;
}

export const requestForgotPasswordCode = async({email}) =>{
  const account = await findOne({
    model:UserModel, 
    filter:{
      email,
      confirmEmail:{$exists:true},
      provider:providerEnum.System
    }
  })
  if (!account) {
    throw NotFoundException({message:"Invalid Account"})
  }
    await verifyEmailOtp({email, subject:emailEnum.ForgetPassword})
  return;
}

export const verifyForgotPasswordCode = async(inputs) =>{

  const { email ,otp } = inputs

  const hashOtp = await get({
    key: otpKey({email, subject:emailEnum.ForgetPassword})
  })

  if (!hashOtp) {
    throw NotFoundException({message:`Expired OTP`})
  }

  if (!await compareHash(otp, hashOtp)) {
    throw ConflictException({message:`Invalid OTP`})
  }

  return;
}

export const resetForgotPasswordCode = async(inputs) =>{

  const {email, otp, password} = inputs

  await verifyForgotPasswordCode({email,otp})

  const account = await findOneAndUpdate({
    model:UserModel,
    filter:{
      email , 
      confirmEmail:{$exists: true}, 
      provider:providerEnum.System
    },
    update:{
      password: await generateHash(password),
      changeCredentialsTime: new Date()
    }
  })

  if (!account.matchedCount) {
    throw NotFoundException({message:"Account Not Exist"})
  }

  const tokenKeys = await keys(baseRevokeTokenKey({userId: account._id}))
  const otpKeys = await keys(otpKey({email, subject:emailEnum.ForgetPassword}))

  await deleteKey([...otpKeys, ...tokenKeys])

  return;
}

export const resetForgotPasswordLink = async ({userId, token, password} = {}) => {
  const storedHash = await get({
  key: forgotPasswordLinkKey({userId})
})
  if (!storedHash) {
    throw NotFoundException({message:"Expired or invalid reset link"})
  }

  const isValid = await compareHash(token, storedHash)
  if (!isValid) {
    throw ConflictException({message:"Invalid reset link"})
  }

  const account = await findOneAndUpdate({
    model:UserModel,
    filter:{
      _id: userId , 
      confirmEmail:{$exists: true}, 
      provider:providerEnum.System
    },
    update:{
      password: await generateHash(password),
      changeCredentialsTime: new Date()
    }
  })
  if (!account) {
    throw NotFoundException({message:"Invalid account"})
  }

  const linkKey = await keys(forgotPasswordLinkKey({userId}))
  const tokenKeys = await keys(baseRevokeTokenKey(account._id))
  await deleteKey([...linkKey, ...tokenKeys])

  return;
}

const verifyGoogleAccount = async (idToken) => {
  const client = new OAuth2Client();
  const ticket = await client.verifyIdToken({
    idToken,
    audience: CLIENT_IDS,
  });
  const payload = ticket.getPayload();
  if (!payload?.email_verified) {
    throw BadRequestException({
      message: "Fail to verify this account with Google",
    });
  }
  return payload;
};

export const signupWithGmail = async ({ idToken }, issuer) => {
  const payload = await verifyGoogleAccount(idToken);

  const checkUserExist = await findOne({
    model: UserModel,
    filter: { email: payload.email },
  });
  if (checkUserExist) {
    if (checkUserExist?.provider == providerEnum.System) {
      throw ConfilectException({
        message: "Account already exist with different provider",
      });
    }
    const account = await loginWithGmail({ idToken }, issuer);
    return { account, status: 200 };
  }

  const user = await create({
    model: UserModel,
    data: [
      {
        firstName: payload.given_name,
        lastName: payload.family_name,
        email: payload.email,
        provider: providerEnum.Google,
        profilePic: payload.picture,
        confirmEmail: new Date(),
      },
    ],
  });

  return { account: await createLoginCredentials(user[0], issuer) };
};

export const loginWithGmail = async ({ idToken }, issuer) => {
  const payload = await verifyGoogleAccount(idToken);
  const user = await findOne({
    model: UserModel,
    filter: { email: payload.email, provider: providerEnum.Google },
  });
  if (!user) {
    throw NotFoundException({ message: "Invalid login data" });
  }
  return await createLoginCredentials(user, issuer);
};

export const login = async (inputs, issuer) => {
  const { email, password } = inputs;
  const user = await findOne({
    model: UserModel,
    filter: {
      email,
      provider: providerEnum.System,
      confirmEmail: { $exists: true },
    },
  });
  if (!user) {
    return NotFoundException({ message: "Invalid login data" });
  }
  const match = await compareHash(password, user.password);
  if (!match) {
    return NotFoundException({ message: "Invalid login data" });
  }

  return await createLoginCredentials(user, issuer);
};

