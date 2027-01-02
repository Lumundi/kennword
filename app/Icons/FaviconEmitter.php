<?php

namespace App\Icons;

/**
 * FaviconEmitter of src/api/icons.rs: an html5gum emitter that keeps only
 * what the icon search needs. It builds tags, with the attributes of link and
 * base (the first of duplicate attributes wins), and hands out a token for a
 * link to an icon, a base with an href, the end tag of head and the start
 * tags of body and frameset. Strings, comments and doctypes are dropped.
 */
final class FaviconEmitter
{
    /**
     * @var array{name: string, attributes: array<array-key, string>, closing: bool}|null
     */
    private ?array $currentToken = null;

    private string $lastStartTag = '';

    /**
     * @var array{string, string}|null The name and the value
     */
    private ?array $currentAttribute = null;

    private bool $emitToken = false;

    /**
     * @return array{name: string, attributes: array<array-key, string>, closing: bool}|null
     */
    public function popToken(): ?array
    {
        if (! $this->emitToken) {
            return null;
        }
        $this->emitToken = false;
        $token = $this->currentToken;
        $this->currentToken = null;

        return $token;
    }

    public function initStartTag(): void
    {
        $this->currentToken = ['name' => '', 'attributes' => [], 'closing' => false];
    }

    public function initEndTag(): void
    {
        $this->currentToken = ['name' => '', 'attributes' => [], 'closing' => true];
    }

    /**
     * @return string|null The state html5gum::naive_next_state picks after a start tag
     */
    public function emitCurrentTag(): ?string
    {
        $this->flushCurrentAttribute(true);
        $this->lastStartTag = '';
        if ($this->currentToken !== null && ! $this->currentToken['closing']) {
            $this->lastStartTag = $this->currentToken['name'];
        }

        return match ($this->lastStartTag) {
            'textarea', 'title' => HtmlTokenizer::RC_DATA,
            'plaintext' => HtmlTokenizer::PLAIN_TEXT,
            'script' => HtmlTokenizer::SCRIPT_DATA,
            'style', 'iframe', 'xmp', 'noembed', 'noframe', 'noscript' => HtmlTokenizer::RAW_TEXT,
            default => null,
        };
    }

    public function pushTagName(string $bytes): void
    {
        if ($this->currentToken !== null) {
            $this->currentToken['name'] .= $bytes;
        }
    }

    public function initAttribute(): void
    {
        $this->flushCurrentAttribute(false);
        $this->currentAttribute = $this->currentToken !== null && ! $this->currentToken['closing'] && in_array($this->currentToken['name'], ['link', 'base'], true)
            ? ['', '']
            : null;
    }

    public function pushAttributeName(string $bytes): void
    {
        if ($this->currentAttribute !== null) {
            $this->currentAttribute[0] .= $bytes;
        }
    }

    public function pushAttributeValue(string $bytes): void
    {
        if ($this->currentAttribute !== null) {
            $this->currentAttribute[1] .= $bytes;
        }
    }

    public function currentIsAppropriateEndTagToken(): bool
    {
        return $this->currentToken !== null && $this->currentToken['closing']
            && $this->lastStartTag !== '' && $this->lastStartTag === $this->currentToken['name'];
    }

    private function flushCurrentAttribute(bool $tagComplete): void
    {
        if ($this->currentToken === null) {
            return;
        }

        if ($this->currentAttribute !== null) {
            [$key, $value] = $this->currentAttribute;
            $this->currentAttribute = null;
            if (! array_key_exists($key, $this->currentToken['attributes'])) {
                $this->currentToken['attributes'][$key] = $value;
            }
        }

        if ($tagComplete) {
            $attributes = $this->currentToken['attributes'];
            $this->emitToken = match ($this->currentToken['name']) {
                'head' => $this->currentToken['closing'],
                'body', 'frameset' => ! $this->currentToken['closing'],
                'base' => ! $this->currentToken['closing'] && array_key_exists('href', $attributes),
                'link' => ! $this->currentToken['closing'] && array_key_exists('href', $attributes) && self::isIconRel($attributes['rel'] ?? ''),
                default => false,
            };
        }
    }

    /**
     * Whether one of the keywords names an icon, and none a mask-icon.
     */
    private static function isIconRel(string $rel): bool
    {
        $keywords = explode(' ', strtolower(strtr($rel, "\t\n\f\r", '    ')));

        return ! in_array('mask-icon', $keywords, true)
            && array_intersect($keywords, ['icon', 'favicon', 'fluid-icon', 'apple-touch-icon', 'apple-touch-icon-precomposed']) !== [];
    }
}
