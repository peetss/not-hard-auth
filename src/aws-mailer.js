import { SendEmailCommand, SESClient } from '@aws-sdk/client-ses';

export function createSesMailer({ from, region = process.env.AWS_REGION, client }) {
  if (!from) throw new Error('A verified AUTH_EMAIL_FROM address is required for SES');
  const ses = client ?? new SESClient({ region });

  return {
    async sendPasswordReset({ email, url, expiresAt }) {
      await ses.send(new SendEmailCommand({
        Source: from,
        Destination: { ToAddresses: [email] },
        Message: {
          Subject: { Data: 'Reset your password' },
          Body: {
            Text: {
              Data: `Use this link to reset your password:\n\n${url}\n\nIt expires at ${expiresAt.toISOString()}.`,
            },
          },
        },
      }));
    },
  };
}
