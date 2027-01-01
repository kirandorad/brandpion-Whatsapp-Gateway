
import { NextRequest, NextResponse } from "next/server";
import { getAuthenticatedUser, canAccessSession } from "@/lib/api-auth";
import { prisma } from "@/lib/prisma";
import fs from "fs";
import path from "path";

// Force dynamic execution at request time.
export const dynamic = "force-dynamic";

// GET: Download media from a WhatsApp message.
export async function GET(
    request: NextRequest,
    {
        params,
    }: {
        params: Promise<{
            sessionId: string;
            messageId: string;
        }>;
    }
) {
    try {
        // Get route parameters.
        const { sessionId, messageId } = await params;

        // Authenticate the requesting user.
        const user = await getAuthenticatedUser(request);

        if (!user) {
            return NextResponse.json(
                {
                    status: false,
                    message: "Unauthorized",
                    error: "Unauthorized",
                },
                { status: 401 }
            );
        }

        // Verify that the user can access this session.
        const canAccess = await canAccessSession(
            user.id,
            user.role,
            sessionId
        );

        if (!canAccess) {
            return NextResponse.json(
                {
                    status: false,
                    message: "Forbidden - Cannot access this session",
                    error: "Forbidden",
                },
                { status: 403 }
            );
        }

        // Find the requested message.
        const message = await prisma.message.findUnique({
            where: {
                id: messageId,
            },
        });

        if (!message) {
            return NextResponse.json(
                {
                    status: false,
                    message: "Message not found",
                    error: "Message not found",
                },
                { status: 404 }
            );
        }

        // Verify that the message belongs to the requested session.
        if (message.sessionId !== sessionId) {
            return NextResponse.json(
                {
                    status: false,
                    message: "Message does not belong to this session",
                    error: "Forbidden",
                },
                { status: 403 }
            );
        }

        // Verify that the message contains media.
        if (!message.mediaUrl) {
            return NextResponse.json(
                {
                    status: false,
                    message: "Message has no media",
                    error: "Message has no media",
                },
                { status: 404 }
            );
        }

        // Handle external HTTP/HTTPS media URLs.
        if (/^https?:\/\//i.test(message.mediaUrl)) {
            return NextResponse.redirect(message.mediaUrl);
        }

        // Resolve permitted media directories.
        const allowedDirs = [
            path.resolve(
                /*turbopackIgnore: true*/ process.cwd(),
                "data",
                "media"
            ),
            path.resolve(
                /*turbopackIgnore: true*/ process.cwd(),
                "public",
                "uploads"
            ),
        ];

        // Resolve the requested media file path.
        const resolvedFilePath = path.resolve(
            /*turbopackIgnore: true*/ process.cwd(),
            message.mediaUrl
        );

        // Ensure the requested file is inside an allowed directory.
        const isAllowedPath = allowedDirs.some((dir) => {
            return (
                resolvedFilePath === dir ||
                resolvedFilePath.startsWith(dir + path.sep)
            );
        });

        if (!isAllowedPath) {
            return NextResponse.json(
                {
                    status: false,
                    message: "Forbidden - Invalid media path",
                    error: "Forbidden",
                },
                { status: 403 }
            );
        }

        // Check whether the media file exists.
        if (
            !fs.existsSync(
                /*turbopackIgnore: true*/ resolvedFilePath
            )
        ) {
            return NextResponse.json(
                {
                    status: false,
                    message: "Media file not found on disk",
                    error: "Media file not found on disk",
                },
                { status: 404 }
            );
        }

        // Ensure the requested path points to a regular file.
        const fileStats = fs.statSync(resolvedFilePath);

        if (!fileStats.isFile()) {
            return NextResponse.json(
                {
                    status: false,
                    message: "Invalid media file",
                    error: "Invalid media file",
                },
                { status: 400 }
            );
        }

        // Read the media file.
        const fileBuffer = fs.readFileSync(resolvedFilePath);

        // Determine the media MIME type.
        const mimeTypeMap: Record<string, string> = {
            IMAGE: "image/jpeg",
            VIDEO: "video/mp4",
            AUDIO: "audio/mpeg",
            DOCUMENT: "application/pdf",
        };

        const mimeType =
            mimeTypeMap[message.type] || "application/octet-stream";

        // Extract and sanitize the filename.
        const fileName = path
            .basename(message.mediaUrl)
            .replace(/[\r\n"]/g, "_");

        // Return the media as a downloadable response.
        return new NextResponse(fileBuffer, {
            status: 200,
            headers: {
                "Content-Type": mimeType,
                "Content-Disposition": `attachment; filename="${fileName}"`,
                "Content-Length": String(fileBuffer.length),
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
            },
        });

    } catch (error) {
        console.error("Download media error:", error);

        return NextResponse.json(
            {
                status: false,
                message: "Failed to download media",
                error: "Failed to download media",
            },
            { status: 500 }
        );
    }
}
